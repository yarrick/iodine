/*
 * Copyright (c) 2006-2014 Erik Ekman <yarrick@kryo.se>,
 * 2006-2009 Bjorn Andersson <flex@kryo.se>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>

#include "config.h"

#ifdef OS_WINDOWS
#include "windows_dns.h"
#else
#include <netdb.h>
#endif

#include "client.h"
#include "common.h"
#include "compat.h"
#include "dns.h"
#include "encoding.h"
#include "process.h"
#include "run_as.h"
#include "sock.h"
#include "tun.h"
#include "udp.h"
#include "ui.h"
#include "util.h"

#define PASSWORD_ENV_VAR "IODINE_PASS"

static void
sighandler(int sig)
{
	(void)sig;
	client_stop();
}

#if HAVE_NORETURN_ATTR
/* mark as no return to help some compilers to avoid warnings
 * about use of uninitialized variables */
static inline void usage(void) __attribute__((noreturn));
static inline void help(FILE * stream, bool verbose) __attribute__((noreturn));
#endif

static void
help(FILE *stream, bool verbose)
{
	fprintf(stream,
		"iodine IP over DNS tunneling client\n\n"
		"Usage: %s [-46fhrv] [-u user] [-t chrootdir] [-d device] [-P password]\n"
		"              [-m maxfragsize] [-M maxlen] [-T type] [-O enc] [-L 0|1] [-I sec]\n"
		"              [-z context] [-F pidfile] [nameserver] topdomain\n", __progname);

	if (!verbose)
		exit(2);

	fprintf(stream,
		"\nOptions to try if connection doesn't work:\n"
		"  -4 to connect only to IPv4\n"
		"  -6 to connect only to IPv6\n"
		"  -T force dns type: NULL, PRIVATE, TXT, SRV, MX, CNAME, A (default: autodetect)\n"
		"  -O force downstream encoding for -T other than NULL: Base32, Base64, Base64u,\n"
		"     Base128, or (only for TXT:) Raw  (default: autodetect)\n"
		"  -I max interval between requests (default 4 sec) to prevent DNS timeouts\n"
		"  -L 1: use lazy mode for low-latency (default). 0: don't (implies -I1)\n"
		"  -m max size of downstream fragments (default: autodetect)\n"
		"  -M max size of upstream hostnames (~100-255, default: 255)\n"
		"  -r to skip raw UDP mode attempt\n"
		"  -P password used for authentication (max 32 chars will be used)\n\n"
		"Other options:\n"
		"  -v to print version info and exit\n"
		"  -h to print this help and exit\n"
		"  -f to keep running in foreground\n"
		"  -u name to drop privileges and run as user 'name'\n"
		"  -t dir to chroot to directory dir\n"
		"  -d device to set tunnel device name\n"
		"  -z context, to apply specified SELinux context after initialization\n"
		"  -F pidfile to write pid to a file\n\n"
		"nameserver is the IP number/hostname of the relaying nameserver. If absent,\n"
		"           /etc/resolv.conf is used\n"
		"topdomain is the FQDN that is delegated to the tunnel endpoint.\n");

	exit(0);
}

static inline void
usage(void)
{
	help(stderr, false);
}

static void
version(void)
{
	ui_log("iodine IP over DNS tunneling client\n"
	       "Version: %s\nLibraries used: %s\n",
	       IODINE_VERSION, USED_LIBS);

	exit(0);
}

int
main(int argc, char **argv)
{
	char *nameserv_host;
	char *topdomain;
	char *errormsg;
	char *username;
	struct run_as_user *run_as;
	char password[33];
	int foreground;
	char *newroot;
	char *context;
	char *device;
	char *pidfile;
	char *qtype;
	char *down_codec;
	int choice;
	sock_t tun_fd;
	sock_t dns_fd;
	int max_downstream_frag_size;
	int autodetect_frag_size;
	int retval;
	int raw_mode;
	int lazymode;
	int selecttimeout;
	int hostname_maxlen;
	int rtable = 0;
	struct net_addr nameservaddr;
	int nameserv_family;
	unsigned int privs;

	nameserv_host = NULL;
	topdomain = NULL;
	errormsg = NULL;
	username = NULL;
	run_as = NULL;
	memset(password, 0, sizeof(password));
	foreground = 0;
	newroot = NULL;
	context = NULL;
	device = NULL;
	pidfile = NULL;
	qtype = NULL;
	down_codec = NULL;

	autodetect_frag_size = 1;
	max_downstream_frag_size = 3072;
	retval = 0;
	raw_mode = 1;
	lazymode = 1;
	selecttimeout = 4;
	hostname_maxlen = 0xFF;
	nameserv_family = AF_UNSPEC;

	progname_init(argv[0]);
	network_init();
	client_init();

	privs = PROC_NEED_TUN | (CAN_DETACH ? PROC_NEED_DETACH : 0);
	while ((choice = getopt(argc, argv, "46vfhru:t:d:R:P:m:M:F:T:O:L:I:z:")) != -1) {
		switch(choice) {
		case '4':
			nameserv_family = AF_INET;
			break;
		case '6':
			nameserv_family = AF_INET6;
			break;
		case 'v':
			version();
			/* NOTREACHED */
			break;
		case 'f':
			privs &= ~(unsigned int)PROC_NEED_DETACH;
			foreground = 1;
			break;
		case 'h':
			help(stdout, true);
			/* NOTREACHED */
			break;
		case 'r':
			raw_mode = 0;
			break;
		case 'u':
			username = optarg;
			privs |= PROC_NEED_SETUID;
			break;
		case 't':
			newroot = optarg;
			privs |= PROC_NEED_CHROOT;
			break;
		case 'd':
			device = optarg;
			break;
		case 'R':
			rtable = atoi(optarg);
			break;
		case 'P':
			strlcpy(password, optarg, sizeof(password));

			/* XXX: find better way of cleaning up ps(1) */
			memset(optarg, 0, strlen(optarg));
			break;
		case 'm':
			autodetect_frag_size = 0;
			max_downstream_frag_size = atoi(optarg);
			break;
		case 'M':
			hostname_maxlen = atoi(optarg);
			if (hostname_maxlen > 255)
				hostname_maxlen = 255;
			if (hostname_maxlen < 10)
				hostname_maxlen = 10;
			break;
		case 'z':
			context = optarg;
			privs |= PROC_NEED_SETCON;
			break;
		case 'F':
			pidfile = optarg;
			privs |= PROC_NEED_PIDFILE;
			break;
		case 'T':
			qtype = optarg;
			if (client_set_qtype(optarg))
				errx(5, "Invalid query type '%s'", optarg);
			break;
		case 'O':       /* not -D, is Debug in server */
			down_codec = optarg;
			break;
		case 'L':
			lazymode = atoi(optarg);
			if (lazymode > 1)
				lazymode = 1;
			if (lazymode < 0)
				lazymode = 0;
			if (!lazymode)
				selecttimeout = 1;
			break;
		case 'I':
			selecttimeout = atoi(optarg);
			if (selecttimeout < 1)
				selecttimeout = 1;
			break;
		default:
			usage();
			/* NOTREACHED */
		}
	}
	check_privileges(privs, 0);

	argc -= optind;
	argv += optind;

	switch (argc) {
	case 1:
		nameserv_host = get_resolvconf_addr();
		topdomain = strdup(argv[0]);
		break;
	case 2:
		nameserv_host = argv[0];
		topdomain = strdup(argv[1]);
		break;
	default:
		usage();
		/* NOTREACHED */
	}

	if (down_codec && client_set_downenc(down_codec)) {
		if (qtype) {
			warnx("Invalid downstream codec %s for type %s", down_codec, qtype);
		} else {
			warnx("Invalid downstream codec %s", down_codec);
		}
		usage();
		/* NOTREACHED */
	}

	if (max_downstream_frag_size < 1 || max_downstream_frag_size > 0xffff) {
		warnx("Use a max frag size between 1 and 65535 bytes.\n");
		usage();
		/* NOTREACHED */
	}

	if (nameserv_host) {
		int flags = (nameserv_family == AF_UNSPEC) ? AI_ADDRCONFIG : 0;
		if (get_addr(nameserv_host, DNS_PORT, nameserv_family, flags,
			     &nameservaddr)) {
			errx(1, "Cannot lookup nameserver '%s'", nameserv_host);
		}
		client_set_nameserver(&nameservaddr);
	} else {
		warnx("No nameserver found - not connected to any network?\n");
		usage();
		/* NOTREACHED */
	}

	if (check_topdomain(topdomain, 0, &errormsg)) {
		warnx("Invalid topdomain: %s", errormsg);
		usage();
		/* NOTREACHED */
	}

	/* The topdomain plus a small fixed overhead (header + dot +
	   safety, see hostname_need in encoding.c) must fit into the
	   maximum hostname length, otherwise no tunnel payload can ever
	   be carried - and the old code underflowed (size_t) in
	   build_hostname with such a configuration. */
	if (hostname_need(topdomain) > (size_t) hostname_maxlen) {
		warnx("Topdomain too long for -M %d: needs at least %zu characters. "
			"Use a shorter topdomain or a larger -M.",
			hostname_maxlen, hostname_need(topdomain));
		usage();
		/* NOTREACHED */
	}

	client_set_selecttimeout(selecttimeout);
	client_set_lazymode(lazymode);
	client_set_topdomain(topdomain);
	client_set_hostname_maxlen(hostname_maxlen);

	if (username != NULL) {
		if ((run_as = run_as_user_lookup(username)) == NULL) {
			warnx("User %s does not exist!\n", username);
			usage();
			/* NOTREACHED */
		}
	}

	if (strlen(password) == 0) {
		if (NULL != getenv(PASSWORD_ENV_VAR))
			snprintf(password, sizeof(password), "%s", getenv(PASSWORD_ENV_VAR));
		else
			ui_read_password(password, sizeof(password));
	}

	client_set_password(password);

	if ((tun_fd = open_tun(device)) == INVALID_SOCK) {
		retval = 1;
		goto cleanup1;
	}
	if ((dns_fd = open_udp_client(nameservaddr.addr.ss_family)) == INVALID_SOCK) {
		warn("socket");
		retval = 1;
		goto cleanup2;
	}
	ui_log("Opened IPv%d UDP socket\n",
		nameservaddr.addr.ss_family == AF_INET6 ? 6 : 4);
	if (rtable > 0)
		sock_setrtable(dns_fd, rtable);

	signal(SIGINT, sighandler);
	signal(SIGTERM, sighandler);

	ui_log("Sending DNS queries for %s to %s\n",
		topdomain, format_addr(&nameservaddr));

	do_confine(privs);
	if (client_handshake(dns_fd, raw_mode, autodetect_frag_size, max_downstream_frag_size)) {
		retval = 1;
		goto cleanup2;
	}

	if (client_get_conn() == CONN_RAW_UDP) {
		ui_log("Sending raw traffic directly to %s\n", client_get_raw_addr());
	}

	/* Drop any tun packets received so far (MDNS etc) during possibly slow handshake. */
	tun_flush_rx(tun_fd);

	ui_log("Connection setup complete, transmitting data.\n");

	if (foreground == 0)
		do_detach();

	if (pidfile != NULL)
		do_pidfile(pidfile);

	if (newroot != NULL)
		do_chroot(newroot);

	if (run_as != NULL) {
		if (run_as_user_switch(run_as)) {
			warnx("Could not switch to user %s!\n", username);
			usage();
			/* NOTREACHED */
		}
	}

	if (context != NULL)
		do_setcon(context);
	do_confine(PROC_NEED_NONE);

	client_tunnel(tun_fd, dns_fd);

cleanup2:
	close_udp(dns_fd);
	close_tun(tun_fd);
cleanup1:

	return retval;
}

