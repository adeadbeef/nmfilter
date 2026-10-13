#include "nmfilter.h"
#include "timing.h"
#include "vendor/khashl.h"
#define USE_EVENTFD
#include "ring_buffer.h"

#include <stdio.h>
#include <unistd.h>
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
#include <sys/socket.h>

#include <pthread.h>

#define DEFAULT_NOTIFY_LISTEN_BACKLOG 32
#define DEFAULT_PKTS_CLEANUP_INTERVAL 3
#define DEFAULT_BYTES_CLEANUP_INTERVAL 60*60*12
#define DEFAULT_BURST 1 << 16
#define DEFAULT_RING_BUFFER_SIZE 4096
#define DEFAULT_PKTS_DETECTION_INTERVAL 1
#define DEFAULT_BYTES_DETECTION_INTERVAL 60
#define DEFAULT_PKTS_THRESHOLD 0
#define DEFAULT_BYTES_THRESHOLD -1

#define SECOND_NS 1000000000
#define ETHERTYPE_IP_BE 0x8

static volatile sig_atomic_t stop = 0;

#ifdef DEBUG_PERF
static int T_COUNT_IP;
#endif // DEBUG_PERF

struct nm_port {
	struct nm_port *peer;
	struct nm_desc *port;
	enum fwd_direction direction;
};

struct notify {
	int socket;
	int32_t backlog;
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
	khint_t key, hash;
	pkt_counters_t_m_bucket_t pkt_bucket;
	bytes_counters_t_m_bucket_t bytes_bucket;
	struct nm_desc *src = port->port;
	struct nm_desc *dest = port->peer->port;
	struct pkt_counter *pktc;
	uint32_t j, k;
	int si = src->first_rx_ring;
	int di = dest->first_tx_ring;
	int m;
	char *pkt;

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

			pkt = NETMAP_BUF(
			       rxring, rslot->buf_idx);

			if (port->direction == INBOUND) {
#ifdef DEBUG_PERF
				timing_start(nf->tctx, T_COUNT_IP);
#endif // DEBUG_PERF

				eth = (struct ether_header *)pkt;

				if (likely(eth->ether_type == ETHERTYPE_IP_BE)) {
					iph = (struct ip *)(pkt + sizeof(struct ether_header));
					addr = iph->ip_src.s_addr;

					hash = kh_hash_uint32(addr);

					pkt_bucket.key = addr;
					key = pkt_counters_m_getp_core(nf->pkts, &pkt_bucket, hash);
					if (key == kh_end(nf->pkts))
						key = pkt_counters_m_putp_core(
							nf->pkts,
							&pkt_bucket,
							hash,
							&absent);

					pktc = &kh_val(nf->pkts, key);
					if (likely(pktc->counter != UINT32_MAX)) {
						pktc->counter++;
					}
#ifdef DEBUG_PERF
					timing_end(nf->tctx, T_COUNT_IP);
#endif // DEBUG_PERF
				}
			} else if (nf->bytes_detection_threshold > 0) {
				eth = (struct ether_header *)pkt;

				if (likely(eth->ether_type == ETHERTYPE_IP_BE)) {
					iph = (struct ip *)(pkt + sizeof(struct ether_header));
					addr = iph->ip_dst.s_addr;

					hash = kh_hash_uint32(addr);

					bytes_bucket.key = addr;
					key = bytes_counters_m_getp_core(nf->bytes, &bytes_bucket, hash);
					if (key == kh_end(nf->bytes))
						key = bytes_counters_m_putp_core(
							nf->bytes,
							&bytes_bucket,
							hash,
							&absent);

					if (likely(kh_val(nf->bytes, key) <= UINT64_MAX - rslot->len)) {
						kh_val(nf->bytes, key) += rslot->len;
					}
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

static void ignore_signal(int sig)
{
	(void)sig;
}

void *notification_thread(void *arg)
{
	struct notify *info;
	struct kevent *ev;
	struct sockaddr peer;
	socklen_t peer_addr_len;
	int *conns;
	int32_t conn_len;
	uint32_t ip;
	int nevt;
	int kq;

	info = arg;
	kq = -1;
	nevt = 4;
	conn_len = 0;

	ev = malloc(sizeof(*ev)*info->backlog + 4);
	if (ev == NULL)
		goto err;

	conns = malloc(sizeof(int)*info->backlog);
	if (conns == NULL)
		goto err;

	kq = kqueue();
	if (kq == -1)
		goto err;

	if (kmod(kq, ring_buffer_fd(info->ip_queue), EVFILT_READ, EV_ADD | EV_ENABLE, info->ip_queue) < 0) {
		goto err;
	}

	if (kmod(kq, info->socket, EVFILT_READ, EV_ADD | EV_ENABLE, &info->socket) < 0) {
		goto err;
	}

	if (kmod(kq, SIGTERM, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, NULL) < 0) {
		goto err;
	}

	if (kmod(kq, SIGINT, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, NULL) < 0) {
		goto err;
	}

	memset(conns, -1, sizeof(int)*info->backlog);

	while (!stop) {
		int n = kevent(kq, NULL, 0, ev, nevt, NULL);
		if (n == -1) {
			perror("kevent wait");
			goto err;
		}

		for (int i = 0; i < n; i++) {
			if (ev[i].filter == EVFILT_SIGNAL) {
				stop = 1;
				break;
			}

			if (ev[i].udata == info->ip_queue) {
				for (uint64_t j = 0; j < (uint64_t)ev[i].data; j++) {
					if (ring_buffer_read(info->ip_queue, &ip) == 0) {
						int s = 0;
						for (int32_t k = 0; s < conn_len && k < info->backlog; k++) {
							if (conns[k] == -1)
								continue;

							s++;
	   						if (send(conns[k], &ip, sizeof(ip), 0) == -1) {
								printf("peer disconnected\n");
								kmod(kq, conns[k], EVFILT_READ, EV_DELETE, &conns[k]);
								shutdown(conns[k], SHUT_RDWR);
								close(conns[k]);
								conns[k] = -1;
								conn_len--;
								nevt--;
							}
						}
					}
				}
			} else if (ev[i].udata == &info->socket) {
				if (conn_len == info->backlog) {
					continue;
				}

				int slot = -1;
				for (int32_t k = 0; k < info->backlog; k++) {
					if (conns[k] == -1) {
						slot = k;
						break;
					}
				}

				if (slot == -1) {
					continue;
				}

				conns[slot] = accept(info->socket, &peer, &peer_addr_len);
				if (conns[slot] == -1) {
					perror("accept");
					continue;
				}

				printf("peer connected\n");

				if (kmod(kq, conns[slot], EVFILT_READ, EV_ADD | EV_ENABLE, &conns[slot]) < 0) {
					perror("kmod");
					shutdown(conns[slot], SHUT_RDWR);
					close(conns[slot]);
					conns[slot] = -1;
					continue;
				}

				conn_len++;
				nevt++;
			} else {
				int *entry = (int*)ev[i].udata;
				int fd = *entry;
				if (fd != -1 && ev[i].flags & EV_EOF) {
					printf("peer disconnected\n");
					kmod(kq, fd, EVFILT_READ, EV_DELETE, entry);
					shutdown(fd, SHUT_RDWR);
					close(fd);
					*entry = -1;
					conn_len--;
					nevt--;
				}
			}
		}
	}

err:
	if (kq != -1) {
		close(kq);
	}

	for (int32_t k = 0; k < info->backlog; k++) {
		if (conns[k] != -1) {
			shutdown(conns[k], SHUT_RDWR);
			close(conns[k]);
		}
	}

	return NULL;
}

void show_help(const char *progname)
{
	fprintf(stderr, "usage: %s [-tbsdnclr] <iface> <sockpath>\n", progname);
	fprintf(stderr, "\nrequired args:\n");
	fprintf(stderr, "\t<iface>\t\tinterface name to bind netmap\n");
	fprintf(stderr, "\t<sockpath>\tpath to unix socket to send notifications\n");
	fprintf(stderr, "\noptional args:\n");
	fprintf(stderr, "\t-t threshold\tpackets detection threshold. default: %d\n", DEFAULT_PKTS_THRESHOLD);
	fprintf(stderr, "\t-b threshold\tbytes detection threshold, disabled by default. default: %d\n", DEFAULT_PKTS_THRESHOLD);
	fprintf(stderr, "\t-s burst\tmaximum forward packet burst. default: %d\n", DEFAULT_BURST);
	fprintf(stderr, "\t-d detection_interval\ttime in seconds between packets detection. default: %d\n", DEFAULT_PKTS_DETECTION_INTERVAL);
	fprintf(stderr, "\t-n detection_interval\ttime in seconds between bytes detection. default: %d\n", DEFAULT_BYTES_DETECTION_INTERVAL);
	fprintf(stderr, "\t-c cleanup_interval\ttime in seconds between packets cleanup. default: %d\n", DEFAULT_PKTS_CLEANUP_INTERVAL);
	fprintf(stderr, "\t-c cleanup_interval\ttime in seconds between bytes cleanup. default: %d\n", DEFAULT_BYTES_CLEANUP_INTERVAL);
	fprintf(stderr, "\t-l size\tlisten backlog of the unix server. default: %d\n", DEFAULT_NOTIFY_LISTEN_BACKLOG);
	fprintf(stderr, "\t-r size\tring buffer size. default: %d\n", DEFAULT_RING_BUFFER_SIZE);
}

int main(int argc, char *argv[])
{
	nmfilter *nf = NULL;
	struct nm_port nic;
	struct nm_port host;
	char *iface;
	char *socket_path;
	struct sockaddr_un sock_addr;
	struct notify notify;
	pthread_t notify_thid;
	ring_buffer *notify_chn = NULL;
	uint32_t last_now_a, last_now_b, last_now_c, last_now_d, now, addr, next_gen;
	khint_t key;
	int32_t rb_size;
	uint32_t pkts_threshold, bytes_threshold, burst, pkts_cleanup_interval, \
		bytes_cleanup_interval, pkt_detection_interval, bytes_detection_interval;
	struct pkt_counter *info;
	int sock = -1;
	int kq = -1;
	int rc = 1;
	int opt;

	pkt_detection_interval = DEFAULT_PKTS_DETECTION_INTERVAL;
	bytes_detection_interval = DEFAULT_BYTES_DETECTION_INTERVAL;
	pkts_threshold = DEFAULT_PKTS_THRESHOLD;
	bytes_threshold = DEFAULT_BYTES_THRESHOLD;
	notify.backlog = DEFAULT_NOTIFY_LISTEN_BACKLOG;
	rb_size = DEFAULT_RING_BUFFER_SIZE;
	burst = DEFAULT_BURST;
	pkts_cleanup_interval = DEFAULT_PKTS_CLEANUP_INTERVAL;
	bytes_cleanup_interval = DEFAULT_BYTES_CLEANUP_INTERVAL;

	while ((opt = getopt(argc, argv, "t:b:s:c:e:d:n:l:r:h")) != -1) {
		switch (opt) {
		case 't':
			pkts_threshold = atoi(optarg);
			if (pkts_threshold < 1) {
				fprintf(stderr, "invalid threshold, should be a positive number, got %s\n", optarg);
				return 1;
			}
			break;
		case 'b':
			bytes_threshold = atoi(optarg);
			break;
		case 's':
			burst = atoi(optarg);
			if (burst < 1) {
				fprintf(stderr, "invalid burst, should be a positive number, got %s\n", optarg);
				return 1;
			}
			break;
		case 'c':
			pkts_cleanup_interval = atoi(optarg);
			if (pkts_cleanup_interval < 1) {
				fprintf(stderr, "invalid packets cleanup interval, should be a positive number, got %s\n", optarg);
				return 1;
			}
			break;
		case 'e':
			bytes_cleanup_interval = atoi(optarg);
			if (bytes_cleanup_interval < 1) {
				fprintf(stderr, "invalid bytes cleanup interval, should be a positive number, got %s\n", optarg);
				return 1;
			}
			break;
		case 'd':
			pkt_detection_interval = atoi(optarg);
			if (pkt_detection_interval < 1) {
				fprintf(stderr, "invalid packets detection interval, should be a positive number, got %s\n", optarg);
				return 1;
			}
			break;
		case 'n':
			bytes_detection_interval = atoi(optarg);
			if (bytes_detection_interval < 1) {
				fprintf(stderr, "invalid bytes detection interval, should be a positive number, got %s\n", optarg);
				return 1;
			}
			break;
		case 'l':
			notify.backlog = atoi(optarg);
			if (notify.backlog < 1) {
				fprintf(stderr, "invalid backlog, should be a positive number, got %s\n", optarg);
				return 1;
			}
			break;
		case 'r':
			rb_size = atoi(optarg);
			if (rb_size < 1) {
				fprintf(stderr, "invalid ring buffer size, should be a positive number, got %s\n", optarg);
				return 1;
			}
			break;
		case 'h':
		case '?':
			show_help(argv[0]);
			return 1;
		default:
			fprintf(stderr, "unknown flag %s\n\n", optarg);
			show_help(argv[0]);
			return 1;
		}
	}

	if (argc - optind < 2) {
		fprintf(stderr, "expected required args\n\n");
		show_help(argv[0]);
		return 1;
	}

	iface = argv[optind];
	socket_path = argv[optind + 1];

	pkt_detection_interval *= SECOND_NS;
	bytes_detection_interval *= SECOND_NS;
	pkts_cleanup_interval *= SECOND_NS;
	bytes_cleanup_interval *= SECOND_NS;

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

	if (listen(sock, notify.backlog) == -1) {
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
	nic.direction = INBOUND;

	host.peer = &nic;
	host.direction = OUTBOUND;

	nf = (nmfilter *)malloc(sizeof(nmfilter));
	if (!nf) {
		perror("init_nmfilter");
		goto exit;
	}

	memset(nf, 0, sizeof(nmfilter));

	nf->pkts = pkt_counters_init();
	nf->bytes = bytes_counters_init();
	nf->pkt_detection_threshold = pkts_threshold;
	nf->bytes_detection_threshold = bytes_threshold;
	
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

	notify_chn = ring_buffer_init(rb_size, sizeof(uint32_t));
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

#ifdef DEBUG_PERF
	timing_ctx_t *tctx = timing_init();
	nf->tctx = tctx;
	int T_NIC_READ = timing_register(tctx, "nic_read");
	int T_NIC_WRITE = timing_register(tctx, "nic_write");
	T_COUNT_IP = timing_register(tctx, "count_ip");
	int T_THRESHOLD_CHECK = timing_register(tctx, "threshold_check");
	int T_CLEANUP = timing_register(tctx, "cleanup");
#endif // DEBUG_PERF

	last_now_a = last_now_b = last_now_c = last_now_d = now = now_ns();

	while (!stop) {
		int n = kevent(kq, NULL, 0, ev, 4, NULL);
		if (n == -1) {
			rc = -1;
			perror("kevent wait");
			goto exit;
		}

		now = now_ns();

		for (int i = 0; i < n; i++) {
			struct nm_port *port = ev[i].udata;

			if (ev[i].filter == EVFILT_READ) {
#ifdef DEBUG_PERF
				timing_start(tctx, T_NIC_READ);
#endif // DEBUG_PERF
				int pending = forward(nf, port, burst);
				ioctl(port->peer->port->fd, NIOCTXSYNC, NULL);
				if (pending) { /* let tx drain */
					kmod(kq, port->port->fd, EVFILT_READ, EV_DISABLE, port);
					kmod(kq, port->peer->port->fd, EVFILT_WRITE, EV_ENABLE, port->peer);
				}
#ifdef DEBUG_PERF
				timing_end(tctx, T_NIC_READ);
#endif // DEBUG_PERF
			} else {
#ifdef DEBUG_PERF
				timing_start(tctx, T_NIC_WRITE);
#endif // DEBUG_PERF
				struct nm_port *src = port->peer;
				int pending = forward(nf, src, burst);
				ioctl(port->port->fd, NIOCTXSYNC, NULL);
				if (!pending) { /* can stop tx */
					kmod(kq, port->port->fd, EVFILT_WRITE, EV_DISABLE, port);
					kmod(kq, src->port->fd, EVFILT_READ, EV_ENABLE, src);
				}
#ifdef DEBUG_PERF
				timing_end(tctx, T_NIC_WRITE);
#endif // DEBUG_PERF
			}
		}

		if ((now - last_now_a) > pkt_detection_interval) {
#ifdef DEBUG_PERF
			timing_start(tctx, T_THRESHOLD_CHECK);
#endif // DEBUG_PERF
			last_now_a = now;
			next_gen = nf->generation + 1;
			kh_foreach(nf->pkts, key) {
				info = &kh_val(nf->pkts, key);
				if (nf->generation == info->generation && \
					info->counter > nf->pkt_detection_threshold) {

					addr = kh_key(nf->pkts, key);
					ring_buffer_write(nf->notify_queue, &addr);
				} else if (info->counter) {
					info->generation = next_gen;
				}
			}

			nf->generation++;
#ifdef DEBUG_PERF
			timing_end(tctx, T_THRESHOLD_CHECK);
#endif // DEBUG_PERF
		} else if ((now - last_now_b) > pkts_cleanup_interval) {
#ifdef DEBUG_PERF
			timing_start(tctx, T_CLEANUP);
#endif // DEBUG_PERF
			last_now_b = now;
			pkt_counters_m_clear(nf->pkts);
			nf->generation = 0;
#ifdef DEBUG_PERF
			timing_end(tctx, T_CLEANUP);
#endif // DEBUG_PERF
		}

		if ((now - last_now_c) > bytes_detection_interval) {
			last_now_c = now;
			kh_foreach(nf->bytes, key) {
				if (kh_val(nf->bytes, key) > nf->bytes_detection_threshold) {
					addr = kh_key(nf->bytes, key);
					ring_buffer_write(nf->notify_queue, &addr);
				}
			}
		} else if ((now - last_now_d) > bytes_cleanup_interval) {
			last_now_d = now;
			bytes_counters_clear(nf->bytes);
		}
	}

	if (pthread_join(notify_thid, NULL) != 0) {
		perror("pthread_join");
		goto exit;
	}

#ifdef DEBUG_PERF
	timing_print(tctx);
#endif // DEBUG_PERF
	rc = 0;

exit:
	if (nf) {
		if (nf->pkts)
			pkt_counters_destroy(nf->pkts);
		if (nf->bytes)
			bytes_counters_destroy(nf->bytes);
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
