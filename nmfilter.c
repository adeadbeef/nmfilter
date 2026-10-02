#include "nmfilter.h"
#include "timing.h"
#include <stdio.h>
#include <stdatomic.h>
#include <unistd.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#define NETMAP_WITH_LIBS
#include <net/netmap_user.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/if_ether.h>
#include <immintrin.h>
#include <sys/event.h>

#define BURST 1024

#define ETHERTYPE_IP_BE 0x8
#define ETHERTYPE_ARP_BE 0x608

static volatile sig_atomic_t stop = 0;

struct nm_port {
	struct nm_port *peer;
	struct nm_desc *port;
};

void handle_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static inline int forward(struct nm_port *port, int limit) {
	struct nm_desc *src = port->port;
	struct nm_desc *dest = port->peer->port;
	int j, k;
	int si = src->first_rx_ring;
	int di = dest->first_tx_ring;
	int m;

	while (si <= src->last_rx_ring && di <= dest->last_tx_ring) {
		struct netmap_ring *rxring =
			NETMAP_RXRING(src->nifp, si);

		if (nm_ring_empty(rxring)) {
			si++;
			continue;
		}

		struct netmap_ring *txring = NETMAP_TXRING(
			dest->nifp, di);
		if (nm_ring_empty(txring)) {
			di++;
			continue;
		}

		m = nm_ring_space(rxring);
		if (m < limit)
			limit = m;

		m = nm_ring_space(txring);
		if (m < limit)
			limit = m;

		j = rxring->head;
		k = txring->head;

		while (limit-- > 0 && j != rxring->tail && k != txring->tail) {
			struct netmap_slot *rslot =
				&rxring->slot[j];
			struct netmap_slot *tslot =
				&txring->slot[k];

			uint32_t tmp = tslot->buf_idx;
			tslot->buf_idx = rslot->buf_idx;
			rslot->buf_idx = tmp;
			tslot->len = rslot->len;
			tslot->flags = (rslot->flags & NS_MOREFRAG) | NS_BUF_CHANGED;
			rslot->flags |= NS_BUF_CHANGED;

			j = nm_ring_next(rxring, j);
			k = nm_ring_next(txring, k);
		}

		rxring->head = rxring->cur = j;
		txring->head = txring->cur = k;
	}

	for (; si <= src->last_rx_ring; si++) {
		if (!nm_ring_empty(NETMAP_RXRING(src->nifp, si)))
			return 1;
	}

	return 0;
}

nmfilter *init_nmfilter(groups *dt)
{
	nmfilter *nf = (nmfilter *)malloc(sizeof(nmfilter));
	if (!nf) {
		perror("malloc");
		return NULL;
	}

	atomic_init(&nf->dt, dt);

	return nf;
}

static int kmod(int kq, int fd, short filter, int flags, void *ud)
{
	struct kevent c;
	EV_SET(&c, fd, filter, flags, 0, 0, ud);
	return kevent(kq, &c, 1, NULL, 0, NULL);
}

int main(int argc, char *argv[])
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s <interface>\n", argv[0]);
		return 1;
	}

	groups *gr = NULL;
	nmfilter *nf = NULL;
	struct nm_port nic;
	struct nm_port host;
	int kq = -1;
	int rc = 1;

	gr = (groups*)malloc(sizeof(groups));
	if (!gr) {
		perror("init_groups");
		goto exit;
	}

	nf = init_nmfilter(gr);
	if (!nf) {
		perror("init_nmfilter");
		goto exit;
	}

	char nic_if[64];
	if (!snprintf(nic_if, sizeof(nic_if), "netmap:%s", argv[1])) {
		perror("snprintf");
		goto exit;
	}

	char host_if[64];
	if (!snprintf(host_if, sizeof(host_if), "netmap:%s^", argv[1])) {
		perror("snprintf");
		goto exit;
	}

	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	nic.port = nm_open(nic_if, NULL, 0, NULL);
	if (!nic.port) {
		perror("nm_open nic");
		goto exit;
	}

	host.port = nm_open(host_if, NULL, NM_OPEN_NO_MMAP, nic.port);
	if (!host.port) {
		perror("nm_open host");
		goto exit;
	}

	nic.peer = &host;
	host.peer = &nic;

	fprintf(stderr, "netmap filter running on %s\n", argv[1]);
	fprintf(stderr, "nic: %d nic rx rings, %d tx rings, memsize %ldKB\n",
		nic.port->req.nr_rx_rings, nic.port->req.nr_tx_rings,
		nic.port->memsize / 1024);
	fprintf(stderr, "host: %d rx rings, %d tx rings, memsize %ldKB\n",
		host.port->req.nr_rx_rings, host.port->req.nr_tx_rings,
		host.port->memsize / 1024);

	struct kevent ev[4];

	kq = kqueue();
	if (kq == -1) {
		rc = -1;
		perror("kqueue");
		goto exit;
	}

	if (kmod(kq, nic.port->fd, EVFILT_READ, EV_ADD | EV_ENABLE, &nic) < 0) {
		rc = -1;
		perror("kevent nic");
		goto exit;
	}

	if (kmod(kq, host.port->fd, EVFILT_READ, EV_ADD | EV_ENABLE, &host) < 0) {
		rc = -1;
		perror("kevent host");
		goto exit;
	}

	if (kmod(kq, nic.port->fd, EVFILT_WRITE, EV_ADD | EV_DISABLE, &nic) < 0) {
		rc = -1;
		perror("kevent nic");
		goto exit;
	}

	if (kmod(kq, host.port->fd, EVFILT_WRITE, EV_ADD | EV_DISABLE, &host) < 0) {
		rc = -1;
		perror("kevent host");
		goto exit;
	}

	timing_ctx_t *tctx = timing_init();
	int T_NIC_PARSING = timing_register(tctx, "nic_pkt_parsing");
	int T_NIC_DRAIN = timing_register(tctx, "nic_ring_drain");
	int T_SIMD_SCAN = timing_register(tctx, "simd_scan");
	int T_NIC_FORWARD = timing_register(tctx, "nic_forward_pkt");
	int T_IOCTL_HOST = timing_register(tctx, "ioctl_host_tx");
	int T_IOCTL_NIC = timing_register(tctx, "ioctl_nic_tx");
	int T_HOST_DRAIN = timing_register(tctx, "host_ring_drain");

	while (!stop) {
		int n = kevent(kq, NULL, 0, ev, 4, NULL);
		if (n == -1) {
			if (errno == EINTR)
				continue;

			rc = -1;
			perror("kevent wait");
			goto exit;
		}

		for (int i = 0; i < n; i++) {
			struct nm_port *port = ev[i].udata;

			if (ev[i].filter == EVFILT_READ) {
				int pending = forward(port, BURST);
				ioctl(port->peer->port->fd, NIOCTXSYNC, NULL);
				if (pending) { /* let tx drain */
					kmod(kq, port->port->fd, EVFILT_READ, EV_DISABLE, port);
					kmod(kq, port->peer->port->fd, EVFILT_WRITE, EV_ENABLE, port->peer);
				}
			} else {
				struct nm_port *src = port->peer;
				int pending = forward(src, BURST);
				ioctl(port->port->fd, NIOCTXSYNC, NULL);
				if (!pending) { /* can stop tx */
					kmod(kq, port->port->fd, EVFILT_WRITE, EV_DISABLE, port);
					kmod(kq, src->port->fd, EVFILT_READ, EV_ENABLE, src);
				}
			}
		}
	}

	timing_print(tctx);
	rc = 0;

exit:
	if (gr) {
		free(gr);
	}
	if (nf) {
		free(nf);
	}
	if (nic.port) {
		nm_close(nic.port);
	}
	if (host.port) {
		nm_close(host.port);
	}
	if (kq != -1) {
		close(kq);
	}
	return rc;
}
