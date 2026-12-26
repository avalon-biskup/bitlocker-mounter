// BitLocker Mounter. Copyright (C) 2026 avalon-biskup
// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * blserve - unlocks a BitLocker volume with libdislocker and exposes the
 * decrypted volume as ONE file through a private NFSv3 server on 127.0.0.1.
 * macOS' own NFS client mounts it, so no kernel extension / macFUSE is needed.
 * Only macOS can use it: every request needs a random 256-bit handle, which is given out once, to the first
 * mount, and which the kernel never reveals.
 * (Local sockets looked tidier, but a volume was lost over one: a single missing reply is fatal there.)
 *
 *   blserve <device> ro|rw password|recovery     (secret on stdin, one line)
 *   blserve <device> ro|rw keyfile               (contents of a startup key .BEK file on stdin, as one line of hex)
 *   blserve <device> ro|rw clear                 (no secret: the drive's protection is suspended)
 *   blserve <device> restore-header <file> [force]
 *
 * Environment: BL_DIR = private work folder ("stats", "header"), BL_STEPS=1 = progress on fd 3:
 *   "STEP <name>", "PROTECTOR <type> <id>" (ways to unlock this drive), and "UNCLEAN ro|rw" if the NTFS volume was
 *   not closed properly. After "UNCLEAN rw" it reads one more line from stdin: "rw" to write anyway, anything else
 *   (or nothing) opens the drive read-only.
 * On success prints "READY <port> <token> <size> <mode>" and keeps serving in the background.
 * SIGUSR1 = save everything, close the drive, exit. SIGUSR2 = save now. SIGINFO = mounted (see handed_out).
 * SIGWINCH = forget cached blocks, so that what is read next really comes from the drive.
 * Exit codes: 2 wrong key/unsupported, 3 not BitLocker, 4 cannot open, 10 no permission, 1 other.
 * Links dislocker => GPL-2.0-or-later.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include "ssl_bindings.h"
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/disk.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sandbox.h>
#include "dislocker/dislocker.h"
#include "dislocker/config.h"
#include "dislocker/inouts/inouts.h"
#include "dislocker/return_values.h"

#define FNAME "volume.img"
#define MAXIO (256 * 1024)
#define MAXRPC (MAXIO + 4096)
#define FHLEN 32

static dis_context_t ctx;
static uint64_t vsize;
static int readonly, devfd = -1;
static uid_t owner;
static time_t born;
static char token[33];
static uint8_t fh_dir[FHLEN], fh_file[FHLEN], wverf[8];
/* Shared: reads and whole-sector writes (the kernel never overlaps those). Exclusive: partial-sector
 * writes, which read-modify-write, and shutdown. */
static pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
static uint16_t secsize = 512;
static _Atomic int dirty, sync_failed;
static _Atomic uint64_t st_rd, st_wr, st_lastw, st_dirty0; /* bytes moved; ms times */
static _Atomic int st_rerr, st_werr, st_serr, flushing;
static _Atomic time_t st_saved;
static int statfd = -1;
static _Atomic int write_failed; /* sticky: reported on COMMIT so an fsync() sees it */

/* ---- XDR ---- */
typedef struct { uint8_t *p, *e; int bad; } rd_t;
typedef struct { uint8_t *b; size_t n; } wr_t;
static uint32_t g32(rd_t *r) { if (r->bad || r->e - r->p < 4) { r->bad = 1; return 0; } uint32_t v; memcpy(&v, r->p, 4); r->p += 4; return ntohl(v); }
static uint64_t g64(rd_t *r) { uint64_t h = g32(r); return h << 32 | g32(r); }
static uint8_t *gopq(rd_t *r, uint32_t *len, uint32_t max) {
	uint32_t n = g32(r); size_t pad = ((size_t)n + 3) & ~(size_t)3;
	if (r->bad || n > max || (size_t)(r->e - r->p) < pad) { r->bad = 1; *len = 0; return r->p; }
	uint8_t *q = r->p; r->p += pad; *len = n; return q;
}
static void p32(wr_t *w, uint32_t v) { v = htonl(v); memcpy(w->b + w->n, &v, 4); w->n += 4; }
static void p64(wr_t *w, uint64_t v) { p32(w, (uint32_t)(v >> 32)); p32(w, (uint32_t)v); }
static void pfix(wr_t *w, const void *d, size_t n) { memcpy(w->b + w->n, d, n); w->n += n; while (w->n & 3) w->b[w->n++] = 0; }
static void popq(wr_t *w, const void *d, uint32_t n) { p32(w, n); pfix(w, d, n); }

/* ---- status file, read by the app ---- */
static uint64_t nowms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
static void put_stats(const char *state) {
	static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; static char last[256]; static int final;
	char b[257]; pthread_mutex_lock(&m);
	if (statfd >= 0 && !final) {
		int n = snprintf(b, sizeof b, "state=%s rd=%llu wr=%llu dirty=%d flushing=%d rerr=%d werr=%d serr=%d saved=%lld", state,
			(unsigned long long)st_rd, (unsigned long long)st_wr, dirty, flushing, st_rerr, st_werr, st_serr, (long long)st_saved);
		memset(b + n, ' ', 255 - (size_t)n); b[255] = '\n';
		if (memcmp(b, last, 256)) { memcpy(last, b, 256); pwrite(statfd, b, 256, 0); }
		final = !strcmp(state, "closed") || !strcmp(state, "failed");
	}
	pthread_mutex_unlock(&m);
}
static void *stats(void *a) { (void)a; for (;;) { put_stats("open"); usleep(250000); } }

/* ---- volume ---- */
static int vol_sync(void) {
	/* Serialised, so eject cannot close the drive while a flush is still running. */
	static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	int rc = 0;
	if (readonly) return 0;
	pthread_mutex_lock(&m);
	if (atomic_exchange(&dirty, 0)) {
		flushing = 1;
		if (fsync(devfd) != 0 && errno != ENOTSUP && errno != EINVAL && errno != ENOTTY) rc = -1;
		if (fcntl(devfd, F_FULLFSYNC) != 0 && ioctl(devfd, DKIOCSYNCHRONIZECACHE) != 0 &&
		    errno != ENOTTY && errno != ENOTSUP && errno != EINVAL) rc = -1;
		if (rc) { dirty = 1; st_serr++; } else st_saved = time(NULL);
		flushing = 0;
	}
	pthread_mutex_unlock(&m);
	return rc;
}
/* macOS sends every disk image write as FILE_SYNC. Flushing the drive's own cache for each one makes a
 * hard drive crawl, so (like fsync() on any Mac volume) a write is acknowledged once the drive has it.
 * The drive's cache is flushed as soon as writing pauses, at least every two seconds, on COMMIT and on eject. */
static void mark_dirty(void) { uint64_t t = nowms(); st_lastw = t; if (!atomic_exchange(&dirty, 1)) st_dirty0 = t; }
static void *flusher(void *a) {
	(void)a;
	for (;;) {
		usleep(100000);
		if (!dirty) continue;
		uint64_t t = nowms();
		if (t - st_lastw < 300 && t - st_dirty0 < 2000) continue;
		if (vol_sync()) { sync_failed = 1; sleep(2); }
	}
}

/* ---- block cache ----
 * macOS rewrites a whole 256 KB NFS block to change 16 KB of it, and reads it back from us every time.
 * Keeping decrypted blocks in memory turns those reads into memory copies instead of drive seeks.
 * Strictly write-through: the drive is always written first. A block's lock is held across drive I/O
 * AND the cache update, so the cache can never hold something older than the drive. */
#define CB MAXIO
#define NSLOT 768      /* 192 MB at most, allocated as used */
#define NPROT 576      /* slots that blocks used more than once may hold, so big copies don't evict them */
#define NHASH 1024
#define NLOCK 64
typedef struct { uint64_t blk, used; uint8_t *d; int valid, prot, next; } slot_t;
static slot_t slots[NSLOT]; static int hashv[NHASH]; static uint64_t tick; static int nprot;
static pthread_mutex_t cm = PTHREAD_MUTEX_INITIALIZER, bl[NLOCK];
static void cache_init(void) { for (int i = 0; i < NHASH; i++) hashv[i] = -1; for (int i = 0; i < NLOCK; i++) pthread_mutex_init(&bl[i], NULL); }
static int cfind(uint64_t b) { for (int i = hashv[b % NHASH]; i >= 0; i = slots[i].next) if (slots[i].blk == b) return i; return -1; }
static void cunlink(int i) { int *p = &hashv[slots[i].blk % NHASH]; while (*p != i) p = &slots[*p].next; *p = slots[i].next; slots[i].valid = 0; if (slots[i].prot) { slots[i].prot = 0; nprot--; } }
static int lru(int prot) { int best = -1; for (int i = 0; i < NSLOT; i++) if (slots[i].valid && slots[i].prot == prot && (best < 0 || slots[i].used < slots[best].used)) best = i; return best; }
/* All c* functions below run with the block's own lock held. */
static int cget(uint64_t b, size_t o, size_t n, uint8_t *out) {
	pthread_mutex_lock(&cm); int i = cfind(b);
	if (i >= 0) {
		memcpy(out, slots[i].d + o, n); slots[i].used = ++tick;
		if (!slots[i].prot) { slots[i].prot = 1; if (++nprot > NPROT) { int v = lru(1); slots[v].prot = 0; nprot--; } }
	}
	pthread_mutex_unlock(&cm); return i >= 0;
}
static void cput(uint64_t b, const uint8_t *d, size_t n) {
	pthread_mutex_lock(&cm);
	if (cfind(b) < 0) {
		int i = -1; for (int k = 0; k < NSLOT; k++) if (!slots[k].valid) { i = k; break; }
		if (i < 0) { i = lru(0); if (i < 0) i = lru(1); cunlink(i); }
		if (!slots[i].d) slots[i].d = malloc(CB);
		if (slots[i].d) {
			memcpy(slots[i].d, d, n); slots[i].blk = b; slots[i].valid = 1; slots[i].used = ++tick;
			slots[i].next = hashv[b % NHASH]; hashv[b % NHASH] = i;
		}
	}
	pthread_mutex_unlock(&cm);
}
static void cupdate(uint64_t b, size_t o, const uint8_t *d, size_t n) { pthread_mutex_lock(&cm); int i = cfind(b); if (i >= 0) memcpy(slots[i].d + o, d, n); pthread_mutex_unlock(&cm); }
static void cache_clear(void) { pthread_mutex_lock(&cm); for (int i = 0; i < NSLOT; i++) if (slots[i].valid) cunlink(i); pthread_mutex_unlock(&cm); } /* always safe: the drive has everything */
static void cdrop(uint64_t b) { pthread_mutex_lock(&cm); int i = cfind(b); if (i >= 0) cunlink(i); pthread_mutex_unlock(&cm); }

#ifndef DEV_READ
#define DEV_READ(buf, off, n) dislock(ctx, buf, (off_t)(off), n)
#define DEV_WRITE(buf, off, n) enlock(ctx, buf, (off_t)(off), n)
#endif
static int vread(uint8_t *out, uint64_t off, uint32_t n) {
	while (n) {
		uint64_t b = off / CB; size_t o = off % CB, c = CB - o < n ? CB - o : n, full = vsize - b * CB < CB ? vsize - b * CB : CB;
		pthread_mutex_t *l = &bl[b % NLOCK]; int ok = 1;
		pthread_mutex_lock(l);
		if (!cget(b, o, c, out)) {
			/* one buffer per worker: a fresh 256 KB malloc() per miss costs a map, 64 page faults and an unmap */
			static __thread uint8_t *t; if (!t) t = malloc(CB);
			st_rd += full;
			if (t && DEV_READ(t, b * CB, full) == (int)full) { cput(b, t, full); memcpy(out, t + o, c); }
			else ok = DEV_READ(out, off, c) == (int)c; /* a bad sector elsewhere in the block must not fail this read */
		}
		pthread_mutex_unlock(l);
		if (!ok) { st_rerr++; return -1; }
		out += c; off += c; n -= (uint32_t)c;
	}
	return 0;
}
static int vwrite(uint8_t *d, uint64_t off, uint32_t n) {
	while (n) {
		uint64_t b = off / CB; size_t o = off % CB, c = CB - o < n ? CB - o : n; pthread_mutex_t *l = &bl[b % NLOCK];
		pthread_mutex_lock(l); mark_dirty();
		int ok = DEV_WRITE(d, off, c) == (int)c; mark_dirty();
		if (ok) st_wr += c; else st_werr++;
		if (ok) cupdate(b, o, d, c); else cdrop(b); /* unknown state on the drive: forget it */
		pthread_mutex_unlock(l);
		if (!ok) return -1;
		d += c; off += c; n -= (uint32_t)c;
	}
	return 0;
}

/* ---- NFS ---- */
enum { OK = 0, NOENT = 2, EIO_ = 5, ACCES = 13, NOTDIR = 20, INVAL = 22, ROFS = 30, STALE = 70, NOTSUPP = 10004 };
static int kind(rd_t *r) { /* 1 dir, 2 file, 0 bad */
	uint32_t n; uint8_t *f = gopq(r, &n, 64);
	if (r->bad || n != FHLEN) return 0;
	if (!memcmp(f, fh_dir, FHLEN)) return 1;
	if (!memcmp(f, fh_file, FHLEN)) return 2;
	return 0;
}
static void attr(wr_t *w, int k) {
	uint64_t sz = k == 2 ? vsize : 512;
	p32(w, k == 2 ? 1 : 2); p32(w, k == 2 ? (readonly ? 0400 : 0600) : 0700); p32(w, k == 2 ? 1 : 2);
	p32(w, owner); p32(w, 0); p64(w, sz); p64(w, sz); p32(w, 0); p32(w, 0); p64(w, 0x424c); p64(w, (uint64_t)k + 1);
	for (int i = 0; i < 3; i++) { p32(w, (uint32_t)born); p32(w, 0); }
}
static void post(wr_t *w, int k) { if (k) { p32(w, 1); attr(w, k); } else p32(w, 0); }
static void wcc(wr_t *w, int k) { p32(w, 0); post(w, k); }

static void nfs(uint32_t proc, rd_t *r, wr_t *w) {
	int k;
	if (proc == 0) return;
	k = kind(r);
	if (!k) { p32(w, STALE); if (proc != 1) { p32(w, 0); if (proc == 2 || proc == 7 || proc == 21 || (proc >= 8 && proc <= 15)) p32(w, 0); } return; }
	switch (proc) {
	case 1: p32(w, OK); attr(w, k); break;
	case 2: { /* SETATTR: accept no-ops, refuse resizing */
		if (g32(r)) g32(r); if (g32(r)) g32(r); if (g32(r)) g32(r);
		int bad = 0; if (g32(r)) bad = g64(r) != vsize;
		p32(w, bad ? INVAL : OK); wcc(w, k); break; }
	case 3: {
		uint32_t n; uint8_t *s = gopq(r, &n, 1024); int t = 0;
		if (k != 1) { p32(w, NOTDIR); post(w, k); break; }
		if (n == strlen(FNAME) && !memcmp(s, FNAME, n)) t = 2;
		else if ((n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.')) t = 1;
		if (!t) { p32(w, NOENT); post(w, 1); break; }
		p32(w, OK); popq(w, t == 2 ? fh_file : fh_dir, FHLEN); post(w, t); post(w, 1); break; }
	case 4: { uint32_t m = g32(r) & 0x3f;
		if (k == 1) m &= 0x03; else m &= readonly ? 0x01 : 0x0d;
		p32(w, OK); post(w, k); p32(w, m); break; }
	case 6: {
		uint64_t off = g64(r); uint32_t cnt = g32(r); if (cnt > MAXIO) cnt = MAXIO;
		if (k != 2 || r->bad) { p32(w, INVAL); post(w, k); break; }
		if (off >= vsize) cnt = 0; else if (cnt > vsize - off) cnt = (uint32_t)(vsize - off);
		size_t save = w->n; p32(w, OK); post(w, 2); p32(w, cnt); p32(w, off + cnt >= vsize); p32(w, cnt);
		if (cnt) {
			if (vread(w->b + w->n, off, cnt)) { w->n = save; p32(w, EIO_); post(w, 2); break; }
			w->n += cnt; while (w->n & 3) w->b[w->n++] = 0;
		}
		break; }
	case 7: {
		uint64_t off = g64(r); g32(r); uint32_t stable = g32(r), n; uint8_t *d = gopq(r, &n, MAXIO);
		if (readonly) { p32(w, ROFS); wcc(w, k); break; }
		if (k != 2 || r->bad || off > vsize || n > vsize - off) { p32(w, INVAL); wcc(w, k); break; }
		if (atomic_exchange(&sync_failed, 0)) { write_failed = 1; p32(w, EIO_); wcc(w, 2); break; }
		if (n && vwrite(d, off, n)) { write_failed = 1; p32(w, EIO_); wcc(w, 2); break; }
		p32(w, OK); wcc(w, 2); p32(w, n); p32(w, stable ? 2 : 0); pfix(w, wverf, 8); break; }
	case 16: case 17: {
		uint64_t ck = g64(r); if (k != 1) { p32(w, NOTDIR); post(w, k); break; }
		p32(w, OK); post(w, 1); p64(w, 1);
		static const char *nm[] = { ".", "..", FNAME };
		for (uint64_t i = ck; i < 3; i++) {
			int t = i == 2 ? 2 : 1; p32(w, 1); p64(w, (uint64_t)t + 1); popq(w, nm[i], (uint32_t)strlen(nm[i])); p64(w, i + 1);
			if (proc == 17) { post(w, t); p32(w, 1); popq(w, t == 2 ? fh_file : fh_dir, FHLEN); }
		}
		p32(w, 0); p32(w, 1); break; }
	case 18: p32(w, OK); post(w, k); p64(w, vsize); p64(w, 0); p64(w, 0); p64(w, 3); p64(w, 0); p64(w, 0); p32(w, 0); break;
	case 19: p32(w, OK); post(w, k); for (int i = 0; i < 2; i++) { p32(w, MAXIO); p32(w, MAXIO); p32(w, 4096); } p32(w, 8192); p64(w, vsize); p32(w, 0); p32(w, 1); p32(w, 0x18); break;
	case 20: p32(w, OK); post(w, k); p32(w, 1); p32(w, 255); p32(w, 1); p32(w, 1); p32(w, 0); p32(w, 1); break;
	case 21: { int bad = write_failed || vol_sync(); write_failed = 0; p32(w, bad ? EIO_ : OK); wcc(w, k); if (!bad) pfix(w, wverf, 8); break; }
	case 5: p32(w, INVAL); post(w, k); break;
	case 14: p32(w, ROFS); wcc(w, 0); wcc(w, 0); break;
	case 15: p32(w, ROFS); post(w, 0); wcc(w, 0); break;
	default: p32(w, ROFS); wcc(w, 0); break;
	}
}

static int rdall(int s, uint8_t *b, size_t n) { while (n) { ssize_t k = read(s, b, n); if (k < 0 && errno == EINTR) continue; if (k <= 0) return -1; b += k; n -= (size_t)k; } return 0; }
static int wrall(int s, const uint8_t *b, size_t n) { while (n) { ssize_t k = write(s, b, n); if (k < 0 && errno == EINTR) continue; if (k <= 0) return -1; b += k; n -= (size_t)k; } return 0; }

/* One reader per connection hands requests to a few workers, so a slow read never blocks the others. */
#define WORKERS 8
#define QUIET_MS 8000
typedef struct { int s, refs; _Atomic int used; pthread_mutex_t m; } conn_t;
typedef struct job { struct job *next; conn_t *c; size_t len; uint8_t d[]; } job_t;
static job_t *qhead, **qtail = &qhead; static int qn;
static pthread_mutex_t qm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t qc = PTHREAD_COND_INITIALIZER, qspace = PTHREAD_COND_INITIALIZER;

static void unref(conn_t *c) {
	pthread_mutex_lock(&c->m); int n = --c->refs; pthread_mutex_unlock(&c->m);
	if (!n) { close(c->s); pthread_mutex_destroy(&c->m); free(c); }
}
static int aligned_write(rd_t r) {
	uint32_t n; gopq(&r, &n, 64); uint64_t off = g64(&r); uint32_t cnt = g32(&r); g32(&r); n = g32(&r);
	return !r.bad && cnt == n && off % secsize == 0 && n % secsize == 0;
}
/* Returns the reply length, or 0 if the request is malformed. */
/* The mount handle is given out once. The mount path (and so the token) is briefly visible to every account
 * in `ps` while mount_nfs runs, and the kernel's request can't be told apart from another program's. So if the
 * token comes back before blctl has confirmed the mount (SIGINFO), someone raced the kernel for it: stop at once,
 * which also makes the real mount fail. After confirmation a repeat is only refused, so it can't cut off a drive in use. */
static _Atomic int handed_out, confirmed;
static size_t handle(uint8_t *in, size_t len, uint8_t *out, conn_t *c_) {
	rd_t r = { in, in + len, 0 }; wr_t w = { out, 4 };
	uint32_t xid = g32(&r), type = g32(&r), rpcv = g32(&r), prog = g32(&r), vers = g32(&r), proc = g32(&r), flav = g32(&r), n;
	uint8_t *cred = gopq(&r, &n, 400); uint32_t cl = n; g32(&r); gopq(&r, &n, 400);
	if (r.bad || type != 0 || rpcv != 2) goto bad;
	/* Only root and the user who unlocked the drive may talk to us */
	uint32_t uid = (uint32_t)-1;
	if (flav == 1) { rd_t c = { cred, cred + cl, 0 }; g32(&c); uint32_t ml; gopq(&c, &ml, 255); uid = g32(&c); if (c.bad) uid = (uint32_t)-1; }
	p32(&w, xid); p32(&w, 1);
	if (proc != 0 && uid != 0 && uid != owner) { p32(&w, 1); p32(&w, 1); p32(&w, 5); }
	else {
		p32(&w, 0); p32(&w, 0); p32(&w, 0); size_t st = w.n; p32(&w, 0);
		if (prog == 100005 && vers == 3) {
			if (proc == 1) {
				uint8_t *path = gopq(&r, &n, 1024);
				int good = !r.bad && n == 33 && path[0] == '/' && !memcmp(path + 1, token, 32);
				if (good && !atomic_exchange(&handed_out, 1)) { p32(&w, OK); popq(&w, fh_dir, FHLEN); p32(&w, 1); p32(&w, 1); }
				else { if (good && !confirmed) _exit(9); p32(&w, ACCES); }
			} else if (proc == 2 || proc == 5) p32(&w, 0);
		} else if (prog == 100003 && vers == 3 && proc <= 21) {
			if (proc) c_->used = 1;
			int excl = proc == 7 && !aligned_write(r);
			if (excl) pthread_rwlock_wrlock(&lock); else pthread_rwlock_rdlock(&lock);
			nfs(proc, &r, &w); pthread_rwlock_unlock(&lock);
		} else {
			w.n = st; int known = prog == 100003 || prog == 100005;
			p32(&w, known ? 2 : 1); if (known) { p32(&w, 3); p32(&w, 3); }
		}
	}
	uint32_t h = htonl(0x80000000u | (uint32_t)(w.n - 4)); memcpy(out, &h, 4);
	return w.n;
bad:
	return 0;
}
static void *worker(void *a) {
	(void)a; uint8_t *out = malloc(MAXRPC); if (!out) _exit(1);
	for (;;) {
		pthread_mutex_lock(&qm); while (!qhead) pthread_cond_wait(&qc, &qm);
		job_t *j = qhead; qhead = j->next; if (!qhead) qtail = &qhead; qn--;
		pthread_cond_signal(&qspace); pthread_mutex_unlock(&qm);
		size_t n = handle(j->d, j->len, out, j->c);
		pthread_mutex_lock(&j->c->m);
		if (!n || wrall(j->c->s, out, n)) shutdown(j->c->s, SHUT_RDWR);
		pthread_mutex_unlock(&j->c->m);
		unref(j->c); free(j);
	}
}
static void *conn(void *a) {
	conn_t *c = a; uint8_t *in = malloc(MAXRPC);
	while (in) {
		size_t len = 0; uint32_t h, last = 0;
		/* Self-healing: if macOS goes quiet with nothing left to answer, it may be waiting for a reply that got
		 * lost. Closing the connection makes it reconnect and ask again. "used" keeps an idle drive from looping. */
		for (;;) {
			struct pollfd pf = { c->s, POLLIN, 0 }; int k = poll(&pf, 1, QUIET_MS);
			if (k != 0) break;
			pthread_mutex_lock(&c->m); int idle = c->refs == 1; pthread_mutex_unlock(&c->m);
			if (idle && c->used) goto done;
		}
		while (!last) {
			if (rdall(c->s, (uint8_t *)&h, 4)) goto done;
			h = ntohl(h); last = h >> 31; h &= 0x7fffffff;
			if (h > MAXRPC - len || rdall(c->s, in + len, h)) goto done;
			len += h;
		}
		job_t *j = malloc(sizeof *j + len); if (!j) goto done;
		j->next = NULL; j->c = c; j->len = len; memcpy(j->d, in, len);
		pthread_mutex_lock(&c->m); c->refs++; pthread_mutex_unlock(&c->m);
		pthread_mutex_lock(&qm); while (qn >= 32) pthread_cond_wait(&qspace, &qm);
		*qtail = j; qtail = &j->next; qn++; pthread_cond_signal(&qc); pthread_mutex_unlock(&qm);
	}
done:
	shutdown(c->s, SHUT_RDWR); free(in); unref(c); return NULL;
}

static void *sigthread(void *a) {
	int sig, rc;
	for (;;) {
		sigwait((sigset_t *)a, &sig);
		if (sig == SIGUSR2) { if (vol_sync()) sync_failed = 1; continue; }
		if (sig == SIGINFO) { confirmed = 1; continue; }
		if (sig == SIGWINCH) { cache_clear(); continue; }
		break;
	}
	pthread_rwlock_wrlock(&lock); /* lets in-flight requests finish */
	for (int i = 0; (rc = vol_sync()) && i < 2; i++) sleep(1);
	put_stats(rc ? "failed" : "closed"); close(devfd); _exit(rc ? 5 : 0);
}
static void nothing(int s) { (void)s; }
static int steps; /* progress for the app, on descriptor 3 */
static void step(const char *n) { if (steps) dprintf(3, "STEP %s\n", n); }
static void die(int code, const char *f, ...) { va_list v; va_start(v, f); vfprintf(stderr, f, v); va_end(v); fputc('\n', stderr); exit(code); }

#ifndef AUTHOPEN
#define AUTHOPEN "/usr/libexec/authopen"
#endif
/* Opens a drive through Apple's authopen: it asks for the administrator password and passes back
 * one open descriptor, so nothing of ours runs as root. Never use its -w flag: that truncates. */
static int authopen(const char *dev, int ro) {
	int sv[2]; if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return -1;
	char fl[16]; snprintf(fl, sizeof fl, "%d", ro ? O_RDONLY : O_RDWR);
	pid_t p = fork(); if (p < 0) return -1;
	if (!p) {
		int n = open("/dev/null", O_RDONLY); dup2(n, 0); dup2(sv[1], 1); close(sv[0]); close(sv[1]); if (steps) close(3);
		execl(AUTHOPEN, "authopen", "-stdoutpipe", "-o", fl, dev, (char *)NULL); _exit(127);
	}
	close(sv[1]);
	char b[64]; struct iovec io = { b, sizeof b }; union { struct cmsghdr h; char c[CMSG_SPACE(sizeof(int))]; } u;
	struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = &u, .msg_controllen = sizeof u };
	ssize_t n; do n = recvmsg(sv[0], &m, 0); while (n < 0 && errno == EINTR);
	int fd = -1;
	if (n >= 0) for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
		if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS) memcpy(&fd, CMSG_DATA(h), sizeof fd);
	close(sv[0]); int st; while (waitpid(p, &st, 0) < 0 && errno == EINTR) ;
	if (fd >= 0) {
		struct stat a, d; /* make sure we were handed the device we asked for */
		if (fstat(fd, &a) || stat(dev, &d) || a.st_rdev != d.st_rdev) { close(fd); return -1; }
		fcntl(fd, F_SETFD, 0);
	}
	return fd;
}

/* ---- header backup ----
 * File: "BLHDRv1\n", u32 records, u64 volume size, 16-byte volume id, then { u64 offset, u32 length, data }…, SHA-256.
 * Holds what is needed to read the drive again if BitLocker's own header is damaged. It contains no usable key:
 * the drive's password or recovery key is still required. */
static int dread(int fd, uint8_t *b, uint64_t off, size_t n) {
	uint64_t s = off & ~4095ull; size_t l = (size_t)((off - s + n + 4095) & ~4095ull); uint8_t *t = malloc(l); int ok = 0;
	if (t) { ssize_t g = pread(fd, t, l, (off_t)s); if (g >= (ssize_t)(off - s + n)) { memcpy(b, t + (off - s), n); ok = 1; } }
	free(t); return ok;
}
static uint64_t le(const uint8_t *p, int n) { uint64_t v = 0; while (n--) v = v << 8 | p[n]; return v; }
static void info_offsets(const uint8_t *h, uint64_t o[3]) { for (int i = 0; i < 3; i++) o[i] = le(h + (memcmp(h + 3, "MSWIN4.1", 8) ? 0xb0 : 0x1b8) + 8 * i, 8); }
#define HB_MAX 400000
static size_t header_collect(int fd, uint8_t *out) {
	uint8_t h[4096]; uint64_t io[3]; uint32_t cnt = 0; size_t n = 36;
	if (!dread(fd, h, 0, sizeof h)) return 0;
	info_offsets(h, io); memcpy(out, "BLHDRv1\n", 8); memset(out + 8, 0, 28);
#define REC(o_, l_) do { uint64_t o = (o_); uint32_t l = (l_); memcpy(out + n, &o, 8); memcpy(out + n + 8, &l, 4); if (dread(fd, out + n + 12, o, l)) { n += 12 + l; cnt++; } } while (0)
	for (int i = 0; i < 3; i++) {
		uint8_t m[4096]; if (!io[i] || io[i] % 4096 || !dread(fd, m, io[i], sizeof m) || memcmp(m, "-FVE-FS-", 8)) continue;
		if (!cnt) {
			uint64_t vs = le(m + 0x10, 8), bo = le(m + 0x38, 8), bn = le(m + 0x1c, 4) * 512;
			memcpy(out + 12, &vs, 8); memcpy(out + 20, m + 0x50, 16);
			REC(0, 8192); if (bo && bo % 4096 == 0 && bn && bn <= 65536 && bn % 4096 == 0) REC(bo, (uint32_t)bn);
		}
		REC(io[i], 65536);
	}
#undef REC
	if (!cnt) return 0;
	memcpy(out + 8, &cnt, 4); SHA256(out, n, out + n); return n + 32;
}
/* Tells the app which protectors the drive has, so it can say which recovery key is needed. Runs sandboxed. */
static void list_protectors(const uint8_t *b, size_t n) {
	size_t p = 36;
	for (uint32_t cnt = (uint32_t)le(b + 8, 4); cnt; cnt--) {
		if (p + 12 > n) return;
		uint64_t o = le(b + p, 8); size_t l = (size_t)le(b + p + 8, 4); p += 12; if (l > n - p) return;
		const uint8_t *m = b + p; p += l; if (!o || l < 0x70 || memcmp(m, "-FVE-FS-", 8)) continue;
		size_t end = 0x40 + (size_t)le(m + 0x40, 4), q = 0x40 + (size_t)le(m + 0x48, 4); if (end > l) end = l;
		while (q + 8 <= end) {
			size_t sz = (size_t)le(m + q, 2); if (sz < 8 || sz > end - q) return;
			const uint8_t *g = m + q + 8;
			if (le(m + q + 4, 2) == 8 && sz >= 36)
				dprintf(3, "PROTECTOR %04X %08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X\n", (unsigned)le(m + q + 34, 2), (unsigned)le(g, 4), (unsigned)le(g + 4, 2),
					(unsigned)le(g + 6, 2), g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
			q += sz;
		}
		return;
	}
}
/* 1 if the NTFS volume inside is marked "dirty" (not closed properly, or Windows wants to check it), 0 if not,
 * -1 if it isn't NTFS or can't tell. Must run before macOS mounts it: the driver sets the same flag while in use. */
static int ntfs_unclean(void) {
	uint8_t b[512], f[4096];
	if (vsize < 1 << 20 || vread(b, 0, sizeof b) || memcmp(b + 3, "NTFS    ", 8)) return -1;
	uint64_t bps = le(b + 11, 2), spc = b[13]; if (spc > 0x80) { if (256 - spc > 12) return -1; spc = 1u << (256 - spc); }
	int c = (int8_t)b[0x40]; uint64_t cl = bps * spc, rec = c > 0 ? (uint64_t)c * cl : c >= -12 ? 1u << -c : 0, mft = le(b + 0x30, 8);
	if (bps < 512 || bps > 4096 || !cl || rec < 1024 || rec > sizeof f || mft > vsize / cl) return -1;
	uint64_t off = mft * cl + 3 * rec; if (off > vsize - rec || vread(f, off, (uint32_t)rec) || memcmp(f, "FILE", 4)) return -1;
	size_t usa = (size_t)le(f + 4, 2), n = (size_t)le(f + 6, 2); if (n < 2 || usa + 2 * n > rec || rec % (n - 1)) return -1;
	size_t st = rec / (n - 1); for (size_t i = 1; i < n; i++) memcpy(f + i * st - 2, f + usa + 2 * i, 2);
	for (size_t a = (size_t)le(f + 0x14, 2); a + 24 <= rec; ) {
		uint64_t type = le(f + a, 4), len = le(f + a + 4, 4); if (type == 0xffffffff || len < 24 || len > rec - a) break;
		size_t co = a + (size_t)le(f + a + 0x14, 2); uint64_t cn = le(f + a + 0x10, 4);
		if (type == 0x70 && !f[a + 8] && cn >= 12 && co + 12 <= rec) return (int)(le(f + co + 10, 2) & 1);
		a += (size_t)len;
	}
	return -1;
}
static void restore_header(int fd, const char *file, int force) {
	uint8_t *b = malloc(HB_MAX), md[32]; FILE *f = fopen(file, "rb"); size_t n = f && b ? fread(b, 1, HB_MAX, f) : 0;
	if (n < 36 + 32 || memcmp(b, "BLHDRv1\n", 8)) die(1, "%s is not a header backup.", file);
	SHA256(b, n - 32, md); if (memcmp(md, b + n - 32, 32)) die(1, "The header backup is damaged.");
	uint32_t cnt = (uint32_t)le(b + 8, 4); int same = 0;
	for (int pass = 0; pass < 2; pass++) {
		size_t p = 36;
		for (uint32_t i = 0; i < cnt; i++) {
			if (p + 12 > n - 32) die(1, "The header backup is damaged.");
			uint64_t o = le(b + p, 8); uint32_t l = (uint32_t)le(b + p + 8, 4); p += 12;
			if (l > n - 32 - p || o % 4096 || l % 4096) die(1, "The header backup is damaged.");
			if (!pass) {
				uint8_t m[4096]; if (!dread(fd, m, o, sizeof m)) die(1, "This drive is too small for that backup, or cannot be read. Nothing was changed.");
				if (l == 65536 && !memcmp(m, "-FVE-FS-", 8)) { if (memcmp(m + 0x50, b + 20, 16)) die(1, "That backup belongs to a different drive, or this drive has been re-encrypted since. Nothing was changed."); same = 1; }
			} else if (pwrite(fd, b + p, l, (off_t)o) != (ssize_t)l) die(1, "Writing the header failed: %s", strerror(errno));
			p += l;
		}
		if (!pass && !same && !force) die(1, "No intact header is left to check this backup against. If you are certain it belongs to this drive, add: force\nNothing was changed.");
	}
	fsync(fd); if (fcntl(fd, F_FULLFSYNC)) ioctl(fd, DKIOCSYNCHRONIZECACHE);
	printf("Header restored.\n"); exit(0);
}

/* From here on this process may use what it already has open and read system libraries, nothing else:
 * a booby-trapped drive that breaks into dislocker finds no files, no network and no programs to run. */
static void quoted(char *out, const char *s) { while (*s) { if (*s == '"' || *s == '\\') *out++ = '\\'; *out++ = *s++; } *out = 0; }
static void lock_down(const char *dev_, const char *log_) {
	/* A disk image can have any name: unescaped, a quote in it could rewrite these rules. */
	static char p[8192], dev[2300], log[2300]; char *err = NULL; int n;
	if (strlen(dev_) >= sizeof dev / 2 || strlen(log_) >= sizeof log / 2) die(1, "path too long");
	quoted(dev, dev_); quoted(log, log_);
	n = snprintf(p, sizeof p, "(version 1)(deny default)(allow process-fork)(allow signal (target self))(allow sysctl-read)"
		"(allow file-read* (literal \"/\") (subpath \"/usr/lib\") (subpath \"/usr/share\") (subpath \"/System/Library\") (subpath \"/private/var/db/timezone\")"
		" (literal \"/dev/null\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/stderr\") (subpath \"/dev/fd\"))"
		"(allow file-write-data (literal \"/dev/null\") (literal \"/dev/stderr\") (subpath \"/dev/fd\") (literal \"%s\"))"
		"(allow file-ioctl (literal \"%s\") (literal \"/dev/null\"))(allow network-inbound (local ip \"localhost:*\"))", log, dev);
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	if (n < 0 || n >= (int)sizeof p || sandbox_init(p, 0, &err)) die(1, "sandbox: %s", err ? err : "?");
}

int main(int c, char **v) {
	int restore = c >= 4 && !strcmp(v[2], "restore-header"), peek = c == 3 && !strcmp(v[2], "read-header");
	if (!restore && !peek && c != 4) die(1, "usage: blserve <device> ro|rw password|recovery|keyfile|clear");
	struct rlimit nocore = { 0, 0 }; setrlimit(RLIMIT_CORE, &nocore); ptrace(PT_DENY_ATTACH, 0, 0, 0); /* keep keys out of debuggers and crash dumps */
	umask(077);
	setvbuf(stdin, NULL, _IONBF, 0); /* or a copy of the password stays in stdio's buffer */
	readonly = !restore && strcmp(v[2], "rw") != 0; steps = getenv("BL_STEPS") != NULL;
	const char *su = getenv("BL_OWNER_UID"), *dir = getenv("BL_DIR"); owner = su ? (uid_t)strtoul(su, 0, 10) : getuid();
	born = time(NULL);
	setenv("LC_ALL", "en_US.UTF-8", 1); /* dislocker needs a UTF-8 locale for accented passwords */

	uint8_t sec[4096]; /* a whole 4K block: short reads fail on 4Kn block devices */
	/* Use the raw /dev/rdisk node: the buffered one splits everything into 16 KB transfers. */
	char dev[1024], path[32], rdir[1024] = "", buf[1100]; int fd;
	if (!strncmp(v[1], "/dev/disk", 9)) snprintf(dev, sizeof dev, "/dev/r%s", v[1] + 5); else strlcpy(dev, v[1], sizeof dev);
	step("auth");
	if (!strncmp(dev, "/dev/", 5) && access(dev, readonly ? R_OK : R_OK | W_OK)) {
		if ((fd = authopen(dev, readonly)) < 0) die(10, "AUTHOPEN_FAILED");
	} else if ((fd = open(dev, readonly ? O_RDONLY : O_RDWR)) < 0 && !readonly && !restore && (errno == EACCES || errno == EROFS || errno == EPERM)) {
		readonly = 1; fd = open(dev, O_RDONLY);
	}
	if (fd < 0) die(4, "Cannot open %s: %s", v[1], strerror(errno));
	/* One session per image file, whatever name it is opened by (a renamed or linked copy is the same file).
	 * Drives are kept to one session by blctl, by device name. */
	struct stat fst; if (!fstat(fd, &fst) && S_ISREG(fst.st_mode) && flock(fd, LOCK_EX | LOCK_NB)) die(4, "This disk image is already open.");
	if (restore) restore_header(fd, v[3], c > 4 && !strcmp(v[4], "force"));
	if (peek) { /* read-only: copies the BitLocker header to stdout for the Drive Info window, then exits */
		uint8_t *hb = malloc(HB_MAX); size_t n = hb ? header_collect(fd, hb) : 0;
		if (!n) die(3, "%s is not a BitLocker volume.", v[1]);
		fwrite(hb, 1, n, stdout); exit(fflush(stdout) ? 1 : 0);
	}
	snprintf(path, sizeof path, "fd:%d", fd);

	if (!dir || !realpath(dir, rdir)) die(1, "BL_DIR is not set.");
	int ls = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t sl = sizeof sa;
	if (ls < 0 || bind(ls, (void *)&sa, sizeof sa) || listen(ls, 16) || getsockname(ls, (void *)&sa, &sl)) die(1, "socket: %s", strerror(errno));
	snprintf(buf, sizeof buf, "%s/stats", rdir); statfd = open(buf, O_RDWR | O_CREAT | O_TRUNC, 0600);
	snprintf(buf, sizeof buf, "%s/header", rdir); int hfd = open(buf, O_RDWR | O_CREAT | O_TRUNC, 0600);
	snprintf(buf, sizeof buf, "%s/log", rdir); lock_down(dev, buf);

	step("header");
	ssize_t got = pread(fd, sec, sizeof sec, 0);
	if (got < 512) die(4, "Cannot read %s: %s", v[1], got < 0 ? strerror(errno) : "too small");
	if (memcmp(sec + 3, "-FVE-FS-", 8) && memcmp(sec + 3, "MSWIN4.1", 8)) die(3, "%s is not a BitLocker volume.", v[1]);

	{ uint8_t *hb = malloc(HB_MAX); size_t n = hb ? header_collect(fd, hb) : 0; if (n) { write(hfd, hb, n); if (steps) list_protectors(hb, n); } free(hb); close(hfd); }

	int rec = !strcmp(v[3], "recovery"), clear = !strcmp(v[3], "clear"), bek = !strcmp(v[3], "keyfile"), kp[2] = { -1, -1 };
	static char secret[16384]; char kpath[32];
	if (!clear) { if (!fgets(secret, sizeof secret, stdin)) die(2, "No password received."); secret[strcspn(secret, "\r\n")] = 0; }
	if (bek) { /* the key file never touches a disk: dislocker reads it back from a pipe */
		uint8_t k[4096]; size_t n = strlen(secret) / 2; unsigned x;
		if (n < 0x40 || n > sizeof k || strlen(secret) % 2) die(2, "BAD_KEYFILE");
		for (size_t i = 0; i < n; i++) { if (sscanf(secret + 2 * i, "%2x", &x) != 1) die(2, "BAD_KEYFILE"); k[i] = (uint8_t)x; }
		if (le(k, 4) > n || le(k, 4) <= 0x30 || le(k + 8, 4) != 0x30 || le(k + 12, 4) > n) die(2, "BAD_KEYFILE");
		if (pipe(kp) || write(kp[1], k, n) != (ssize_t)n) die(1, "pipe");
		close(kp[1]); memset_s(k, sizeof k, 0, sizeof k); snprintf(kpath, sizeof kpath, "/dev/fd/%d", kp[0]);
	}

	ctx = dis_new(); int t = 1; DIS_LOGS lv = L_ERROR;
	dis_setopt(ctx, DIS_OPT_VOLUME_PATH, path); dis_setopt(ctx, DIS_OPT_VERBOSITY, &lv);
	dis_setopt(ctx, DIS_OPT_LOG_FILE_PATH, "/dev/stderr");
	step("key");
	if (readonly) dis_setopt(ctx, DIS_OPT_READ_ONLY, &t);
	dis_setopt(ctx, DIS_OPT_USE_CLEAR_KEY, clear ? &t : NULL);
	if (bek) { dis_setopt(ctx, DIS_OPT_USE_BEK_FILE, &t); dis_setopt(ctx, DIS_OPT_SET_BEK_FILE_PATH, kpath); }
	else if (!clear) {
		if (!rec && !secret[0]) die(2, "Empty password.");
		dis_setopt(ctx, rec ? DIS_OPT_USE_RECOVERY_PASSWORD : DIS_OPT_USE_USER_PASSWORD, &t);
		dis_setopt(ctx, rec ? DIS_OPT_SET_RECOVERY_PASSWORD : DIS_OPT_SET_USER_PASSWORD, secret);
	}
	int rc = dis_initialize(ctx); memset_s(secret, sizeof secret, 0, sizeof secret); if (kp[0] >= 0) close(kp[0]);
	if (rc != DIS_RET_SUCCESS) { fprintf(stderr, "UNLOCK_FAILED %d\n", rc); fflush(stderr); _exit(2); }
	if (dis_is_read_only(ctx)) readonly = 1;
	vsize = dis_inouts_volume_size(ctx); devfd = get_fvevol_fd(ctx); secsize = dis_inouts_sector_size(ctx); if (!secsize) secsize = 512;

	cache_init();
	if (ntfs_unclean() == 1) {
		if (steps) dprintf(3, "UNCLEAN %s\n", readonly ? "ro" : "rw");
		if (!readonly) { char a[16]; if (!fgets(a, sizeof a, stdin) || strncmp(a, "rw", 2)) readonly = 1; }
	}
	arc4random_buf(fh_dir, FHLEN); arc4random_buf(fh_file, FHLEN); arc4random_buf(wverf, 8);
	uint8_t rnd[16]; arc4random_buf(rnd, 16); for (int i = 0; i < 16; i++) snprintf(token + 2 * i, 3, "%02x", rnd[i]);

	step("connect");
	printf("READY %d %s %llu %s\n", ntohs(sa.sin_port), token, vsize, readonly ? "ro" : "rw"); fflush(stdout);
	pid_t p = fork(); if (p < 0) die(1, "fork"); if (p) { printf("PID %d\n", p); fflush(stdout); _exit(0); }
	setsid(); if (steps) close(3); ptrace(PT_DENY_ATTACH, 0, 0, 0); chdir("/"); int nul = open("/dev/null", O_RDWR); dup2(nul, 0); dup2(nul, 1); dup2(nul, 2);

	static sigset_t ss; sigemptyset(&ss); sigaddset(&ss, SIGUSR1); sigaddset(&ss, SIGUSR2); sigaddset(&ss, SIGINFO); sigaddset(&ss, SIGWINCH); pthread_sigmask(SIG_BLOCK, &ss, NULL);
	/* Orderly stop is SIGUSR1. SIGTERM is ignored so a system shutdown cannot kill us while
	 * the kernel still has NTFS data to flush through us. */
	signal(SIGINFO, nothing); signal(SIGWINCH, nothing); /* not left on "ignore": macOS throws such a signal away before sigwait() sees it */
	signal(SIGPIPE, SIG_IGN); signal(SIGHUP, SIG_IGN); signal(SIGTERM, SIG_IGN); signal(SIGINT, SIG_IGN);
	pthread_t th; pthread_create(&th, NULL, sigthread, &ss);
	if (!readonly) { pthread_t ft; pthread_create(&ft, NULL, flusher, NULL); }
	{ pthread_t pt; pthread_create(&pt, NULL, stats, NULL); }
	for (int i = 0; i < WORKERS; i++) { pthread_t wt; pthread_create(&wt, NULL, worker, NULL); pthread_detach(wt); }
	for (;;) {
		int s = accept(ls, NULL, NULL); if (s < 0) { if (errno == EINTR || errno == ECONNABORTED) continue; sleep(1); continue; }
		int one = 1; struct timeval to = { 10, 0 }; /* a stuck send drops the connection instead of blocking everything */
		setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one); setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &to, sizeof to); setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
		conn_t *cn = calloc(1, sizeof *cn); if (!cn) { close(s); continue; }
		cn->s = s; cn->refs = 1; pthread_mutex_init(&cn->m, NULL);
		pthread_t ct; if (pthread_create(&ct, NULL, conn, cn)) unref(cn); else pthread_detach(ct);
	}
}
