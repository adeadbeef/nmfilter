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
#include <sys/sysctl.h>
#include <x86intrin.h>

#define SECOND_MS 1000
#define BURST 1024

#define ETHERTYPE_IP_BE 0x8
#define ETHERTYPE_ARP_BE 0x608

static volatile sig_atomic_t stop = 0;

struct nm_port {
	struct nm_port *peer;
	struct nm_desc *port;
	uint32_t monitor;
};

void handle_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static inline void process_counters(nmfilter *nf, char *pkt)
{
	struct ip *iph;
	struct ether_header *eth;
	uint32_t addr;
	uint32_t offset;
	struct cold_group *cold;

	char buf[INET_ADDRSTRLEN];

	struct in_addr ip_addr = {
		.s_addr = addr
	};

	inet_ntop(AF_INET, &ip_addr, buf, sizeof(buf));

	eth = (struct ether_header *)pkt;

	if (!unlikely(eth->ether_type == ETHERTYPE_IP_BE))
		return;

	iph = (struct ip *)(pkt + sizeof(struct ether_header));
	addr = iph->ip_src.s_addr;
	offset = addr & sizeof(nf->g.cold);

	if (nf->g.temperature[offset]) {
		struct hot_group *hg = NULL;
		int64_t last_free_slot = -1;
		for (uint32_t slot = 0; slot < nf->g.ips_in_hot; slot++) {
			hg = &nf->g.hot[slot];

			if (hg->in_use == 0) {
				if (last_free_slot == -1)
					last_free_slot = slot;
			} else if (hg->addr == addr) {
				break;
			}

			hg = NULL;
		}

		if (hg == NULL) {
			if (last_free_slot == -1) {
				if (nf->g.ips_in_hot == MAX_GROUPS_HOT * IPS_PER_GROUP) {
					// all slots in-use, backpressure...
					printf("all slots in use: %s\n", buf);
					return;
				}

				hg = &nf->g.hot[nf->g.ips_in_hot];
				nf->g.ips_in_hot++;
			} else {
				printf("using slot %ld %s\n", last_free_slot, buf);
				hg = &nf->g.hot[last_free_slot];
			}

			hg->addr = addr;
			hg->in_use = 1;
			hg->counter = 1;

			return;
		}

		if (hg->counter < UINT16_MAX) {
			hg->counter++;
		}

		return;
	}

	cold = &nf->g.cold[offset];

	uint32_t new_in_cache = 1;
	for (uint32_t i = 0; i < nf->g.offsets_used; i++) {
		if (nf->g.offsets_cache[i] == offset) {
			new_in_cache = 0;
			break;
		}
	}

	if (new_in_cache) {
		nf->g.offsets_cache[nf->g.offsets_used] = offset;
		nf->g.offsets_used++;
	}

	if (cold->counter < UINT32_MAX) {
		cold->counter++;
	}
}

static inline void calc_stats(nmfilter *nf)
{
	uint32_t elapsed;
	uint32_t offset;
	struct cold_group *cg;
	struct hot_group *hg;

	for (uint32_t i = 0; i < nf->g.offsets_used; i++) {
		offset = nf->g.offsets_cache[i];

		if (nf->g.temperature[offset]) {
			continue;
		}

		cg = &nf->g.cold[offset];

		elapsed = nf->t.now - cg->ts;

		printf("COLD: offset=%u counter=%u now=%u elapsed=%u\n", offset, cg->counter, nf->t.now, elapsed);

		if (elapsed < (SECOND_MS * 2) && cg->counter > nf->g_cold_threshold) {
			printf("group became hot\n");
			nf->g.temperature[offset] = 1;
		}

		/* reset */
		cg->ts = nf->t.now;
		cg->counter = 0;
	}

	hg = NULL;
	char buf[INET_ADDRSTRLEN];
	for (uint32_t slot = 0; slot < nf->g.ips_in_hot; slot++) {
		hg = &nf->g.hot[slot];

		struct in_addr ip_addr = {
			.s_addr = hg->addr,
		};

		inet_ntop(AF_INET, &ip_addr, buf, sizeof(buf));

		if (hg->in_use) {
			printf("HOT: ip=%s counter=%u now=%u elapsed=%u\n", buf, hg->counter, nf->t.now, nf->t.elapsed);
			hg->counter = 0;
		}
	}

	nf->g.offsets_used = 0;
}

static inline int forward(nmfilter *nf, struct nm_port *port, int limit) {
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

			char *pkt = NETMAP_BUF(
			       rxring, rslot->buf_idx);

			if (port->monitor) {
				process_counters(nf, pkt);
			}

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

static int kmod(int kq, int fd, short filter, int flags, void *ud)
{
	struct kevent c;
	EV_SET(&c, fd, filter, flags, 0, 0, ud);
	return kevent(kq, &c, 1, NULL, 0, NULL);
}

static inline uint64_t ticks_to_ns(uint64_t ticks, uint64_t ns_per_tick)
{
    return (ticks * ns_per_tick) >> 32;
}

int main(int argc, char *argv[])
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s <interface>\n", argv[0]);
		return 1;
	}

	nmfilter *nf = NULL;
	struct nm_port nic;
	struct nm_port host;
	int kq = -1;
	int rc = 1;
	uint64_t tsc_hz;
	uint64_t ns_per_tick;
	size_t tsc_hz_len = sizeof(tsc_hz);
	if (sysctlbyname("machdep.tsc_freq", &tsc_hz, &tsc_hz_len, NULL, 0) < 0) {
		perror("sysctlbyname");
		goto exit;
	}

	ns_per_tick = ((uint64_t)1000000000 << 32) / tsc_hz;

	nf = (nmfilter *)malloc(sizeof(nmfilter));
	if (!nf) {
		perror("init_nmfilter");
		goto exit;
	}

	memset(nf, 0, sizeof(nmfilter));

	nf->g_cold_threshold = 2;
	nf->g_hot_threshold = 512;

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
	nic.monitor = 1;

	host.peer = &nic;
	host.monitor = 0;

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

	nf->t.now = now_ns() / 1000000;

	while (!stop) {
		int n = kevent(kq, NULL, 0, ev, 4, NULL);
		if (n == -1) {
			if (errno == EINTR)
				continue;

			rc = -1;
			perror("kevent wait");
			goto exit;
		}

		uint32_t now = now_ns() / 1000000;
		nf->t.elapsed = now - nf->t.now;

		for (int i = 0; i < n; i++) {
			struct nm_port *port = ev[i].udata;

			if (ev[i].filter == EVFILT_READ) {
				int pending = forward(nf, port, BURST);
				ioctl(port->peer->port->fd, NIOCTXSYNC, NULL);
				if (pending) { /* let tx drain */
					kmod(kq, port->port->fd, EVFILT_READ, EV_DISABLE, port);
					kmod(kq, port->peer->port->fd, EVFILT_WRITE, EV_ENABLE, port->peer);
				}
			} else {
				struct nm_port *src = port->peer;
				int pending = forward(nf, src, BURST);
				ioctl(port->port->fd, NIOCTXSYNC, NULL);
				if (!pending) { /* can stop tx */
					kmod(kq, port->port->fd, EVFILT_WRITE, EV_DISABLE, port);
					kmod(kq, src->port->fd, EVFILT_READ, EV_ENABLE, src);
				}
			}
		}


		if (nf->t.elapsed > SECOND_MS) {
			calc_stats(nf);
			nf->t.now = now;
		}
	}

	timing_print(tctx);
	rc = 0;

exit:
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
