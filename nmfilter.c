#include "nmfilter.h"
#include "timing.h"
#include "vendor/khashl.h"
#include <sys/socket.h>
#define USE_EVENTFD
#include "ring_buffer.h"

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
#include <sys/event.h>
#include <sys/sysctl.h>
#include <sys/un.h>

#include <pthread.h>

#define NOTIFY_SOCKET_LISTEN_BACKLOG 64
#define SECOND_MS 1000
#define CLEANUP_INTERVAL 3
#define BURST 1024

#define ETHERTYPE_IP_BE 0x8
#define ETHERTYPE_ARP_BE 0x608

static volatile sig_atomic_t stop = 0;

struct nm_port {
	struct nm_port *peer;
	struct nm_desc *port;
	uint32_t monitor;
};

struct notify {
	int socket;
	ring_buffer *ip_queue;
};

void handle_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static inline int forward(nmfilter *nf, struct nm_port *port, int limit) {
	struct ip *iph;
	struct ether_header *eth;
	uint32_t addr;
	int absent;
	khint_t key;
	struct counter_info *info;
	struct nm_desc *src = port->port;
	struct nm_desc *dest = port->peer->port;
	int j, k;
	int si = src->first_rx_ring;
	int di = dest->first_tx_ring;
	int m;
	uint32_t monitor = port->monitor;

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

			if (monitor) {
				eth = (struct ether_header *)pkt;

				if (likely(eth->ether_type == ETHERTYPE_IP_BE)) {
					iph = (struct ip *)(pkt + sizeof(struct ether_header));
					addr = iph->ip_src.s_addr;

					key = ip_counters_get(nf->counters, addr);
					if (key == kh_end(nf->counters))
						key = ip_counters_put(
							nf->counters,
							addr,
							&absent);

					kh_val(nf->counters, key).counter++;
				}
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

void *notification_thread(void *arg)
{
	struct notify *info;
	struct kevent ev[3];
	struct sockaddr peer;
	socklen_t peer_addr_len;
	int conn;
	uint32_t ip;
	int nevt;
	int kq;

	info = arg;

	kq = -1;
	conn = -1;

	kq = kqueue();
	if (kq == -1) {
		goto err;
	}

	if (kmod(kq, ring_buffer_fd(info->ip_queue), EVFILT_READ, EV_ADD | EV_ENABLE, info->ip_queue) < 0) {
		goto err;
	}

	if (kmod(kq, info->socket, EVFILT_READ, EV_ADD | EV_ENABLE, &info->socket) < 0) {
		goto err;
	}

	nevt = 2;

	while (!stop) {
		int n = kevent(kq, NULL, 0, ev, nevt, NULL);
		if (n == -1) {
			if (errno == EINTR)
				continue;

			perror("kevent wait");
			goto err;
		}

		for (int i = 0; i < n; i++) {
			if (ev[i].udata == info->ip_queue) {
				for (uint64_t j = 0; j < (uint64_t)ev[i].data; j++) {
					if (ring_buffer_read(info->ip_queue, &ip) == 0) {
						if (conn != -1 && send(conn, &ip, sizeof(ip), 0) == -1) {
							perror("send");
							goto err;
						}
					}
				}
			} else if (ev[i].udata == &info->socket) {
				conn = accept(info->socket, &peer, &peer_addr_len);
				if (conn == -1) {
					perror("accept");
					goto err;
				}

				printf("peer connected\n");

				if (kmod(kq, conn, EVFILT_READ, EV_ADD | EV_ENABLE, &conn) < 0) {
					perror("kmod");
					goto err;
				}

				nevt = 3;
			} else {
				char buf[1];
				if (recv(conn, &buf, 1, 0) == -1) {
					perror("recv");
					goto err;
				}
			}
		}
	}

err:
	if (kq != -1) {
		close(kq);
	}

	if (conn != -1) {
		shutdown(conn, SHUT_RDWR);
		close(conn);
	}

	return NULL;
}

void ignore_signal(int sig)
{
	(void)sig;
}

int main(int argc, char *argv[])
{
	if (argc < 3) {
		fprintf(stderr, "usage: %s <interface> <socket>\n", argv[0]);
		return 1;
	}

	nmfilter *nf = NULL;
	struct nm_port nic;
	struct nm_port host;
	char *iface;
	char *socket_path;
	struct sockaddr_un sock_addr;
	struct notify notify;
	pthread_t notify_thid;
	ring_buffer *notify_chn = NULL;
	uint32_t last_now_a;
	uint32_t last_now_b;
	uint32_t now;
	uint32_t elapsed;
	uint32_t addr;
	uint32_t next_gen;
	khint_t key;
	struct counter_info *info;
	int sock = -1;
	int kq = -1;
	int rc = 1;

	iface = argv[1];
	socket_path = argv[2];

	sock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sock < 0) {
		perror("socket");
		goto exit;
	}

	memset(&sock_addr, 0, sizeof(struct sockaddr_un));
	sock_addr.sun_family = AF_UNIX;
	strncpy(sock_addr.sun_path, socket_path, sizeof(sock_addr.sun_path) - 1);

	if (bind(sock, (struct sockaddr *)&sock_addr, SUN_LEN(&sock_addr)) == -1) {
		perror("bind");
		goto exit;
	}

	if (listen(sock, NOTIFY_SOCKET_LISTEN_BACKLOG) == -1) {
		perror("listen");
		goto exit;
	}

	char nic_if[64];
	if (!snprintf(nic_if, sizeof(nic_if), "netmap:%s", iface)) {
		perror("snprintf");
		goto exit;
	}

	char host_if[64];
	if (!snprintf(host_if, sizeof(host_if), "netmap:%s^", iface)) {
		perror("snprintf");
		goto exit;
	}

	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);
	signal(SIGPIPE, ignore_signal);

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

	nf = (nmfilter *)malloc(sizeof(nmfilter));
	if (!nf) {
		perror("init_nmfilter");
		goto exit;
	}

	memset(nf, 0, sizeof(nmfilter));

	nf->counters = ip_counters_init();

	nf->detection_threshold = 0;
	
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

	notify_chn = ring_buffer_init(1 << 31, sizeof(uint32_t));
	if (notify_chn == NULL) {
		perror("ring_buffer_init");
		goto exit;
	}

	notify.ip_queue = notify_chn;
	notify.socket = sock;

	if (pthread_create(&notify_thid, NULL, &notification_thread, &notify) == -1) {
		perror("pthread_create");
		goto exit;
	}

	nf->notify_queue = notify_chn;

	timing_ctx_t *tctx = timing_init();
	int T_NIC_PARSING = timing_register(tctx, "nic_pkt_parsing");
	int T_NIC_DRAIN = timing_register(tctx, "nic_ring_drain");
	int T_SIMD_SCAN = timing_register(tctx, "simd_scan");
	int T_NIC_FORWARD = timing_register(tctx, "nic_forward_pkt");
	int T_IOCTL_HOST = timing_register(tctx, "ioctl_host_tx");
	int T_IOCTL_NIC = timing_register(tctx, "ioctl_nic_tx");
	int T_HOST_DRAIN = timing_register(tctx, "host_ring_drain");

	last_now_a = last_now_b = now = now_ns() / 1000000;

	while (!stop) {
		int n = kevent(kq, NULL, 0, ev, 4, NULL);
		if (n == -1) {
			if (errno == EINTR)
				continue;

			rc = -1;
			perror("kevent wait");
			goto exit;
		}

		now = now_ns() / 1000000;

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

		if ((now - last_now_a) > SECOND_MS) {
			last_now_a = now;
			next_gen = nf->generation + 1;
			kh_foreach(nf->counters, key) {
				info = &kh_val(nf->counters, key);
				if (nf->generation == info->generation && \
					info->counter > nf->detection_threshold) {

					addr = kh_key(nf->counters, key);
					ring_buffer_write(nf->notify_queue, &addr);
				} else if (info->counter) {
					info->generation = next_gen;
				}
			}

			nf->generation++;
		} else if ((now - last_now_b) > (SECOND_MS * CLEANUP_INTERVAL)) {
			last_now_b = now;
			ip_counters_m_clear(nf->counters);
			nf->generation = 0;
		}
	}

	if (pthread_join(notify_thid, NULL) != 0) {
		perror("pthread_join");
		goto exit;
	}

	timing_print(tctx);
	rc = 0;

exit:
	if (nf) {
		if (nf->counters)
			ip_counters_destroy(nf->counters);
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
	if (sock != -1)
		close(sock);

	if (notify_chn != NULL)
		ring_buffer_free(notify_chn);
	return rc;
}
