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

#define MAX_BLOCKLIST_SIZE 1024 * 1024
#define ETHERTYPE_IP_BE 0x8
#define ETHERTYPE_ARP_BE 0x608
#define KNUTH (uint32_t)2654435761

static volatile int running = 1;

void handle_signal(int sig)
{
	(void)sig;
	running = 0;
}

static inline void forward_pkt(struct netmap_slot *slot,
			       struct netmap_ring *txring)
{
	uint32_t tcur = txring->cur;
	struct netmap_slot *tslot = &txring->slot[tcur];

	uint32_t tmp = tslot->buf_idx;
	tslot->buf_idx = slot->buf_idx;
	slot->buf_idx = tmp;
	tslot->len = slot->len;
	tslot->flags |= NS_BUF_CHANGED;
	slot->flags |= NS_BUF_CHANGED;

	txring->cur = txring->head = nm_ring_next(txring, tcur);
}

static inline uint32_t iphash(uint32_t ip)
{
	return (ip * KNUTH) >> 3;
}

block_list *init_block_list(char *path)
{
	block_list *bl = NULL;
	char *content = NULL;
	FILE *fp = NULL;

	int rc = -1;

	bl = (block_list *)malloc(sizeof(block_list));
	if (!bl) {
		perror("malloc");
		goto exit;
	}

	struct stat st;
	fp = fopen(path, "r");
	if (fstat(fileno(fp), &st) < 0) {
		perror("fstat");
		goto exit;
	}

	if (st.st_size > MAX_BLOCKLIST_SIZE) {
		fprintf(stderr,
			"blocklist file is too large, size %ld, max is %d\n",
			st.st_size, MAX_BLOCKLIST_SIZE);
		goto exit;
	}

	content = (char *)malloc(st.st_size);
	if (fread(content, sizeof(char), st.st_size, fp) < 0) {
		perror("read");
		goto exit;
	}

	char line[64] = { 0 };
	size_t head, line_no, count;
	struct in_addr addr;

	head = line_no = count = 0;

	for (size_t i = 0; i < (size_t)st.st_size; i++) {
		char c = content[i];
		if (c != '\n') {
			continue;
		}

		size_t tail = i;
		if (tail > 0)
			tail--;

		size_t line_size = i - head;
		if (line_size == 0) {
			continue;
		}

		if (line_size < 0) {
			fprintf(stderr, "%s: bug: line_size is negative\n",
				__func__);
			goto exit;
		}

		if (line_size > sizeof(line) - 1) {
			fprintf(stderr, "%s: line %ld is too large\n", __func__,
				line_no);
			goto exit;
		}

		memcpy(line, content + head, line_size);
		line[line_size] = '\0';

		if (!inet_aton((const char *)line, &addr)) {
			fprintf(stderr, "%s: invalid ip addr %s\n", __func__,
				line);
			goto exit;
		}

		if (count < BLOCK_LIST_CAP) {
			int index = iphash(addr.s_addr) & (BLOCK_LIST_CAP - 1);
			bl->l1[index] = addr.s_addr;
			bl->l1_size++;
		} else {
			fprintf(stderr, "too many ip addresses, unsupported\n");
			goto exit;
		}

		head = i + 1;
		count++;
	}

	rc = 0;

exit:
	if (fp) {
		fclose(fp);
	}
	if (content) {
		free(content);
	}
	if (rc != 0 && bl) {
		free(bl);
		bl = NULL;
	}
	return bl;
}

nmfilter *init_nmfilter(block_list *dt)
{
	nmfilter *nf = (nmfilter *)malloc(sizeof(nmfilter));
	if (!nf) {
		perror("malloc");
		return NULL;
	}

	atomic_init(&nf->dt, dt);

	return nf;
}

int main(int argc, char *argv[])
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s <interface> <blocklist>\n", argv[0]);
		return 1;
	}

	block_list *bl = NULL;
	nmfilter *nf = NULL;
	struct nm_desc *nic = NULL;
	struct nm_desc *host = NULL;
	int kq = -1;

	int rc = 1;

	bl = init_block_list(argv[2]);
	if (!bl) {
		perror("init_block_list");
		goto exit;
	}

	fprintf(stderr, "loaded %d block lists in l1\n", bl->l1_size);

	nf = init_nmfilter(bl);
	if (!bl) {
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

	nic = nm_open(nic_if, NULL, 0, NULL);
	if (!nic) {
		perror("nm_open nic");
		goto exit;
	}

	host = nm_open(host_if, NULL, NM_OPEN_NO_MMAP, nic);
	if (!nic) {
		perror("nm_open host");
		goto exit;
	}

	fprintf(stderr, "netmap filter running on %s\n", argv[1]);
	fprintf(stderr, "nic: %d nic rx rings, %d tx rings, memsize %ldKB\n",
		nic->req.nr_rx_rings, nic->req.nr_tx_rings,
		nic->memsize / 1024);
	fprintf(stderr, "host: %d rx rings, %d tx rings, memsize %ldKB\n",
		host->req.nr_rx_rings, host->req.nr_tx_rings,
		host->memsize / 1024);

	struct netmap_slot *slots[PKT_PER_BATCH]
		__attribute__((aligned(64))) = { 0 };
	uint32_t pkt_addrs[PKT_PER_BATCH] __attribute__((aligned(64))) = { 0 };

	int proc_mask = 0;
	int pkt_idx = 0;
	int pkt_count = 0;
	int drop_mask = 0;

	struct kevent event_nic;
	struct kevent event_host_read;
	struct kevent event_host_write;
	struct kevent tevent;

	kq = kqueue();
	if (kq == -1) {
		rc = -1;
		perror("kqueue");
		goto exit;
	}

	EV_SET(&event_nic, nic->fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, nic);
	EV_SET(&event_host_read, host->fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0,
	       host);
	EV_SET(&event_host_write, host->fd, EVFILT_WRITE, EV_ADD | EV_CLEAR, 0,
	       0, host);

	if (kevent(kq, &event_nic, 1, NULL, 0, NULL) == -1) {
		rc = -1;
		perror("kevent nic");
		goto exit;
	}

	if (kevent(kq, &event_host_read, 1, NULL, 0, NULL) == -1) {
		rc = -1;
		perror("kevent host");
		goto exit;
	}

	if (kevent(kq, &event_host_write, 1, NULL, 0, NULL) == -1) {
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

	__m256i knuth_vr = _mm256_set1_epi32(KNUTH);

	int64_t total_pkts = 0;

	while (running) {
		int n = kevent(kq, NULL, 0, &tevent, 1, NULL);
		if (n == -1) {
			if (errno == EINTR)
				continue;

			rc = -1;
			perror("kevent wait");
			goto exit;
		}

		if (n > 0 && tevent.flags & EV_ERROR) {
			rc = -1;
			perror("kevent error");
			goto exit;
		}

		struct nm_desc *ready = (struct nm_desc *)tevent.udata;

		if (likely(ready == nic)) {
			timing_start(tctx, T_NIC_DRAIN);
			for (int ri = 0; ri <= nic->last_rx_ring; ri++) {
				struct netmap_ring *rxring =
					NETMAP_RXRING(nic->nifp, ri);
				struct netmap_ring *txring = NETMAP_TXRING(
					host->nifp, host->first_tx_ring);

				timing_start(tctx, T_NIC_PARSING);
				while (!nm_ring_empty(rxring) &&
				       !nm_ring_empty(txring)) {
					pkt_idx = proc_mask = drop_mask =
						pkt_count = 0;

					do {
						uint32_t cur = rxring->cur;
						struct netmap_slot *slot =
							&rxring->slot[cur];

						char *pkt = NETMAP_BUF(
							rxring, slot->buf_idx);

						struct ether_header *eth =
							(struct ether_header *)
								pkt;

						if (likely(eth->ether_type ==
							   ETHERTYPE_IP_BE)) {
							struct ip *iph =
								(struct ip
									 *)(pkt +
									    sizeof(struct ether_header));

							if (likely(pkt + slot->len >=
								   (char *)iph +
									   sizeof(struct ip))) {
								pkt_addrs[pkt_idx] =
									iph->ip_src
										.s_addr;
								proc_mask |=
									1
									<< pkt_idx;
								slots[pkt_idx] =
									slot;

								pkt_idx++;
							}
						} else if (eth->ether_type ==
							   ETHERTYPE_ARP_BE) {
							struct ether_arp *arph =
								(struct ether_arp
									 *)(pkt +
									    sizeof(struct ether_header));

							if (likely(pkt + slot->len >=
								   (char *)arph +
									   sizeof(struct ip))) {
								if (likely(arph->ea_hdr
										   .ar_pro ==
									   ETHERTYPE_IP_BE)) {
									memcpy(&pkt_addrs
										       [pkt_idx],
									       arph->arp_spa,
									       sizeof(uint32_t));
									proc_mask |=
										1
										<< pkt_idx;
									slots[pkt_idx] =
										slot;

									pkt_idx++;
								}
							}
						}

						pkt_count++;
						total_pkts++;

						rxring->cur = rxring->head =
							nm_ring_next(rxring,
								     cur);
					} while (pkt_count < PKT_PER_BATCH &&
						 !nm_ring_empty(rxring) &&
						 !nm_ring_empty(txring));
					timing_end(tctx, T_NIC_PARSING);

					if (unlikely(pkt_idx == 0)) {
						continue;
					}

					timing_start(tctx, T_SIMD_SCAN);
					// __m256i vr =
					// 	_mm256_loadu_epi32(pkt_addrs);
					// __m256i im =
					// 	_mm256_mul_epi32(vr, knuth_vr);
					// __m256i hts = _mm256_srli_epi32(im, 3);

					// for (int i = 0; i < bl->l1_size;
					//      i += 8) {
					// 	__m256i search =
					// 		_mm256_loadu_epi32(
					// 			bl->l1 + i);
					// 	int pkt_mask = proc_mask &
					// 		       (~drop_mask);
					//
					// 	while (pkt_mask) {
					// 		int k = __builtin_ctz(
					// 			pkt_mask);
					//
					// 		pkt_mask &=
					// 			pkt_mask - 1;
					//
					// 		__m256i vr = _mm256_set1_epi32(
					// 			pkt_addrs[k]);
					// 		__m256i result =
					// 			_mm256_cmpeq_epi32(
					// 				vr,
					// 				search);
					//
					// 		int mask = _mm256_movemask_ps(
					// 			_mm256_castsi256_ps(
					// 				result));
					//
					// 		if (mask) {
					// 			drop_mask |=
					// 				1 << k;
					// 		}
					// 	}
					//
					// 	if (unlikely(drop_mask ==
					// 		     proc_mask)) {
					// 		break;
					// 	}
					// }
					timing_end(tctx, T_SIMD_SCAN);

					timing_start(tctx, T_NIC_FORWARD);
					int fwd_mask = (~drop_mask) & proc_mask;
					// while (fwd_mask) {
					// 	int k = __builtin_ctz(
					// 		fwd_mask);
					// 	forward_pkt(slots[k],
					// 		    txring);
					// 	fwd_mask &=
					// 		fwd_mask - 1;
					// 	// has_host_evts = 1;
					// }
					timing_end(tctx, T_NIC_FORWARD);
				}
			}

			timing_end(tctx, T_NIC_DRAIN);

			timing_start(tctx, T_IOCTL_HOST);
			// ioctl(host->fd, NIOCTXSYNC, NULL);
			timing_end(tctx, T_IOCTL_HOST);
		}

		if (ready == host) {
			timing_start(tctx, T_HOST_DRAIN);
			for (int ri = host->first_rx_ring;
			     ri <= host->last_rx_ring; ri++) {
				struct netmap_ring *rxring =
					NETMAP_RXRING(host->nifp, ri);
				struct netmap_ring *txring = NETMAP_TXRING(
					nic->nifp, nic->first_tx_ring);

				while (!nm_ring_empty(rxring) &&
				       !nm_ring_empty(txring)) {
					uint32_t rcur = rxring->cur;
					struct netmap_slot *rslot =
						&rxring->slot[rcur];

					forward_pkt(rslot, txring);

					rxring->cur = rxring->head =
						nm_ring_next(rxring, rcur);
				}
			}
			timing_end(tctx, T_HOST_DRAIN);

			timing_start(tctx, T_IOCTL_NIC);
			ioctl(nic->fd, NIOCTXSYNC, NULL);
			timing_end(tctx, T_IOCTL_NIC);
		}
	}

	fprintf(stderr, "total pkts processed: %ld\n", total_pkts);
	timing_print(tctx);
	rc = 0;

exit:
	if (bl) {
		free(bl);
	}
	if (nf) {
		free(nf);
	}
	if (nic) {
		nm_close(nic);
	}
	if (host) {
		nm_close(host);
	}
	if (kq != -1) {
		close(kq);
	}
	return rc;
}
