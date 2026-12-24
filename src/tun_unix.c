/*
 * Copyright (c) 2006-2014 Erik Ekman <yarrick@kryo.se>,
 * 2006-2009 Bjorn Andersson <flex@kryo.se>
 * 2013 Peter Sagerson <psagers.github@ignorare.net>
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

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <err.h>

#include "config.h"
#include "compat.h"
#include "ui.h"

#ifdef OS_DARWIN
#include <ctype.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
/* Inline used parts of if_utun.h to compile without it. */
#define UTUN_CONTROL_NAME "com.apple.net.utun_control"
#define UTUN_OPT_IFNAME 2
#include <netinet/ip.h>
#endif

#if !defined(OS_LINUX) && !defined(OS_HAIKU) && !defined(OS_GNU)
#include <sys/sockio.h>
#include <net/route.h>
#include <net/if_dl.h>
#include <netinet/in_var.h>
#elif defined(OS_HAIKU)
#include <sys/sockio.h>
#endif

#define TUN_MAX_TRY 50

#include "tun.h"
#include "common.h"
#include "sock.h"

static char if_name[250];

#ifdef OS_LINUX

#include <linux/if_tun.h>

sock_t
open_tun(const char *tun_device)
{
	int i;
	sock_t tun_fd;
	struct ifreq ifreq;

	if ((tun_fd = open(LINUX_TUN_DEV_PATH, O_RDWR | O_NONBLOCK)) == INVALID_SOCK) {
		warn("open_tun: open(%s)", LINUX_TUN_DEV_PATH);
		return INVALID_SOCK;
	}

	memset(&ifreq, 0, sizeof(ifreq));

	ifreq.ifr_flags = IFF_TUN;

	if (tun_device != NULL) {
		strlcpy(ifreq.ifr_name, tun_device, IFNAMSIZ);
		strlcpy(if_name, tun_device, sizeof(if_name));

		if (ioctl(tun_fd, TUNSETIFF, (void *) &ifreq) != -1) {
			ui_log("Opened %s\n", ifreq.ifr_name);
			sock_set_close_on_exec(tun_fd);
			return tun_fd;
		}

		if (errno != EBUSY) {
			warn("open_tun: ioctl[TUNSETIFF]");
			return INVALID_SOCK;
		}
	} else {
		for (i = 0; i < TUN_MAX_TRY; i++) {
			snprintf(ifreq.ifr_name, IFNAMSIZ, "dns%d", i);

			if (ioctl(tun_fd, TUNSETIFF, (void *) &ifreq) != -1) {
				ui_log("Opened %s\n", ifreq.ifr_name);
				snprintf(if_name, sizeof(if_name), "dns%d", i);
				sock_set_close_on_exec(tun_fd);
				return tun_fd;
			}

			if (errno != EBUSY) {
				warn("open_tun: ioctl[TUNSETIFF]");
				return INVALID_SOCK;
			}
		}

		warn("open_tun: Couldn't set interface name");
	}
	warn("error when opening tun");
	return INVALID_SOCK;
}

#else /* BSD and friends */

#ifdef OS_DARWIN

/* Extract the device number from the name, if given. The value returned will
 * be suitable for sockaddr_ctl.sc_unit, which means 0 for auto-assign, or
 * (n + 1) for manual.
 */
static int
utun_unit(const char *dev)
{
	const char *unit_str = dev;
	int unit = 0;

	if (!dev)
		return -1;

	while (*unit_str != '\0' && !isdigit(*unit_str))
		unit_str++;

	if (isdigit(*unit_str))
		unit = strtol(unit_str, NULL, 10) + 1;

	return unit;
}

static int
open_utun(const char *dev)
{
	struct sockaddr_ctl addr;
	struct ctl_info info;
	char ifname[10];
	socklen_t ifname_len = sizeof(ifname);
	int unit;
	int flags;
	int fd = -1;
	int err = 0;

	fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	if (fd < 0) {
		warn("open_utun: socket(PF_SYSTEM)");
		return -1;
	}

	/* Set socket in non-blocking mode */
	flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0) {
		close(fd);
		return -1;
	}
	if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
		close(fd);
		return -1;
	}

	/* Look up the kernel controller ID for utun devices. */
	bzero(&info, sizeof(info));
	strlcpy(info.ctl_name, UTUN_CONTROL_NAME, MAX_KCTL_NAME);

	err = ioctl(fd, CTLIOCGINFO, &info);
	if (err != 0) {
		warn("open_utun: ioctl(CTLIOCGINFO)");
		close(fd);
		return -1;
	}

	/* Connecting to the socket creates the utun device. */
	addr.sc_len = sizeof(addr);
	addr.sc_family = AF_SYSTEM;
	addr.ss_sysaddr = AF_SYS_CONTROL;
	addr.sc_id = info.ctl_id;
	unit = utun_unit(dev);
	if (unit < 0) {
		close(fd);
		return -1;
	}
	addr.sc_unit = unit;

	err = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	if (err != 0) {
		warn("open_utun: connect(%s)", dev);
		close(fd);
		return -1;
	}

	/* Retrieve the assigned interface name. */
	err = getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname, &ifname_len);
	if (err != 0) {
		warn("open_utun: getsockopt(UTUN_OPT_IFNAME)");
		close(fd);
		return -1;
	}

	strlcpy(if_name, ifname, sizeof(if_name));

	ui_log("Opened %s\n", ifname);
	sock_set_close_on_exec(fd);

	return fd;
}

#endif

sock_t
open_tun(const char *tun_device)
{
	int i;
	sock_t tun_fd;
	char tun_name[50];

	if (tun_device != NULL) {
#ifdef OS_DARWIN
		if (!strncmp(tun_device, "utun", 4)) {
			tun_fd = open_utun(tun_device);
			if (tun_fd != INVALID_SOCK) {
				return tun_fd;
			}
		}
#endif

		snprintf(tun_name, sizeof(tun_name), "/dev/%s", tun_device);
		strlcpy(if_name, tun_device, sizeof(if_name));
		if_name[sizeof(if_name)-1] = '\0';

		if ((tun_fd = open(tun_name, O_RDWR | O_NONBLOCK)) == INVALID_SOCK) {
			warn("open_tun: %s", tun_name);
			return INVALID_SOCK;
		}

		ui_log("Opened %s\n", tun_name);
		sock_set_close_on_exec(tun_fd);
		return tun_fd;
	} else {
		for (i = 0; i < TUN_MAX_TRY; i++) {
			snprintf(tun_name, sizeof(tun_name), "/dev/" TUN_NAME_PREFIX "%d", i);

			if ((tun_fd = open(tun_name, O_RDWR | O_NONBLOCK)) != INVALID_SOCK) {
				ui_log("Opened %s\n", tun_name);
				snprintf(if_name, sizeof(if_name), TUN_NAME_PREFIX "%d", i);
				sock_set_close_on_exec(tun_fd);
				return tun_fd;
			}

			if (errno == ENOENT)
				break;
		}

#ifdef OS_DARWIN
		ui_log("No tun devices found, trying utun\n");
		for (i = 0; i < TUN_MAX_TRY; i++) {
			snprintf(tun_name, sizeof(tun_name), "utun%d", i);
			tun_fd = open_utun(tun_name);
			if (tun_fd != INVALID_SOCK) {
				return tun_fd;
			}
		}
#endif

		warn("open_tun: Failed to open tunneling device");
	}

	return INVALID_SOCK;
}

#endif

void
close_tun(sock_t tun_fd)
{
	if (tun_fd != INVALID_SOCK)
		close(tun_fd);
}

static int
tun_uses_header(void)
{
#if defined (OS_DARWIN)
	/* Darwin tun has no header, Darwin utun does */
	return !strncmp(if_name, "utun", 4);
#elif defined(OS_LINUX) || defined(OS_OPENBSD)
	return 1;
#else
	/* FreeBSD/DragonFlyBSD/NetBSD/Haiku has no header */
	return 0;
#endif
}

int
write_tun(sock_t tun_fd, char *data, size_t len)
{
	if (len < 4)
		return 1;

	if (!tun_uses_header()) {
		data += 4;
		len -= 4;
	} else {
#ifdef OS_LINUX
		// Linux prefixes with 32 bits ethertype
		// 0x0800 for IPv4, 0x86DD for IPv6
		data[0] = 0x00;
		data[1] = 0x00;
		data[2] = 0x08;
		data[3] = 0x00;
#else /* OS_OPENBSD and OS_DARWIN(utun) */
		// BSDs prefix with 32 bits address family
		// AF_INET for IPv4, AF_INET6 for IPv6
		data[0] = 0x00;
		data[1] = 0x00;
		data[2] = 0x00;
		data[3] = 0x02;
#endif
	}

	if (write(tun_fd, data, len) != (ssize_t)len) {
		warn("write_tun");
		return 1;
	}
	return 0;
}

ssize_t
read_tun(sock_t tun_fd, char *buf, size_t len)
{
	if (!tun_uses_header()) {
		int bytes;
		memset(buf, 0, 4);

		bytes = read(tun_fd, buf + 4, len - 4);
		if (bytes < 0) {
			return bytes;
		} else {
			return bytes + 4;
		}
	} else {
		return read(tun_fd, buf, len);
	}
}

#if !defined(OS_LINUX) && !defined(OS_HAIKU) && !defined(OS_GNU)
static int
tun_add_route(struct sockaddr_in *localaddr, struct sockaddr_in *maskaddr)
{
	int rtsock;
	struct sockaddr_in netaddr;
	struct sockaddr_dl devaddr;
	unsigned int ifindex;
	struct {
		struct rt_msghdr rtm;
		struct sockaddr_in dest;
		struct sockaddr_dl iface;
		struct sockaddr_in netmask;
	} msg;

	ifindex = if_nametoindex(if_name);
	if (ifindex == 0) {
		perror("tun_add_route: if_nametoindex failed");
		return 1;
	}

	rtsock = socket(PF_ROUTE, SOCK_RAW, 0);
	if (rtsock < 0) {
		perror("tun_add_route: socket(PF_ROUTE) failed");
		return 1;
	}

	memset(&msg, 0, sizeof(msg));
	msg.rtm.rtm_msglen = sizeof(msg);
	msg.rtm.rtm_version = RTM_VERSION;
	msg.rtm.rtm_type = RTM_ADD;
	msg.rtm.rtm_flags = RTF_UP | RTF_STATIC;
	msg.rtm.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
	msg.rtm.rtm_pid = getpid();

	memcpy(&netaddr, localaddr, sizeof(netaddr));
	netaddr.sin_addr.s_addr &= maskaddr->sin_addr.s_addr;
	memcpy(&msg.dest, &netaddr, sizeof(netaddr));

	memset(&devaddr, 0, sizeof(devaddr));
	devaddr.sdl_len = sizeof(devaddr);
	devaddr.sdl_family = AF_LINK;
	devaddr.sdl_index = ifindex;
	memcpy(&msg.iface, &devaddr, sizeof(devaddr));

	memcpy(&msg.netmask, maskaddr, sizeof(*maskaddr));

	if (write(rtsock, &msg, sizeof(msg)) < 0) {
		if (errno == EEXIST) {
			msg.rtm.rtm_type = RTM_CHANGE;
			if (write(rtsock, &msg, sizeof(msg)) < 0) {
				perror("tun_add_route: Routing change write failed");
				close(rtsock);
				return 1;
			}
		} else {
			perror("tun_add_route: Routing add write failed");
			close(rtsock);
			return 1;
		}
	}

	close(rtsock);
	return 0;
}
#endif

int
tun_setip(const struct in_addr *ip, const struct in_addr *peer_ip, int netbits)
{
	int sock;
	struct sockaddr_in localaddr, peeraddr, maskaddr;
#if defined(OS_LINUX) || defined(OS_GNU)
	struct ifreq ifr;
#elif defined(OS_HAIKU)
	char cmd[512];
	char local_str[INET_ADDRSTRLEN];
	char peer_str[INET_ADDRSTRLEN];
	char mask_str[INET_ADDRSTRLEN];
#else
	struct ifreq ifr;
	struct in_aliasreq ifra;
#endif

	memset(&localaddr, 0, sizeof(localaddr));
	localaddr.sin_family = AF_INET;
	localaddr.sin_addr = *ip;

	memset(&peeraddr, 0, sizeof(peeraddr));
	peeraddr.sin_family = AF_INET;
	peeraddr.sin_addr = *peer_ip;

	memset(&maskaddr, 0, sizeof(maskaddr));
	maskaddr.sin_family = AF_INET;
	if (build_netmask(netbits, &maskaddr.sin_addr)) {
		ui_log("Invalid netmask: %d!\n", netbits);
		return 1;
	}

#ifdef OS_HAIKU
	(void)sock;
	inet_ntop(AF_INET, &localaddr.sin_addr, local_str, sizeof(local_str));
	inet_ntop(AF_INET, &peeraddr.sin_addr, peer_str, sizeof(peer_str));
	inet_ntop(AF_INET, &maskaddr.sin_addr, mask_str, sizeof(mask_str));

	ui_log("Setting IP of %s to %s\n", if_name, local_str);

	snprintf(cmd, sizeof(cmd),
		 "ifconfig %s %s peer %s netmask %s up",
		 if_name, local_str, peer_str, mask_str);
	if (system(cmd) != 0) {
		ui_log("tun_setip: ifconfig failed\n");
		return 1;
	}
	return 0;
#else

	ui_log("Setting IP of %s to %s\n",
		if_name, format_inaddr(&localaddr.sin_addr));
	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0) {
		perror("tun_setip: socket creation failed");
		return 1;
	}

#if defined(OS_LINUX) || defined(OS_GNU)
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, if_name, IFNAMSIZ);

	memcpy(&ifr.ifr_addr, &localaddr, sizeof(localaddr));
	if (ioctl(sock, SIOCSIFADDR, &ifr) < 0) {
		perror("tun_setip: ioctl SIOCSIFADDR failed");
		close(sock);
		return 1;
	}

	memcpy(&ifr.ifr_addr, &peeraddr, sizeof(peeraddr));
	if (ioctl(sock, SIOCSIFDSTADDR, &ifr) < 0) {
		perror("tun_setip: ioctl SIOCSIFDSTADDR failed");
		close(sock);
		return 1;
	}

	memcpy(&ifr.ifr_addr, &maskaddr, sizeof(maskaddr));
	if (ioctl(sock, SIOCSIFNETMASK, &ifr) < 0) {
		perror("tun_setip: ioctl SIOCSIFNETMASK failed");
		close(sock);
		return 1;
	}

	if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) {
		perror("tun_setip: ioctl SIOCGIFFLAGS failed");
		close(sock);
		return 1;
	}

	ifr.ifr_flags |= (IFF_UP | IFF_POINTOPOINT | IFF_RUNNING);
	if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0) {
		perror("tun_setip: ioctl SIOCSIFFLAGS failed");
		close(sock);
		return 1;
	}
	close(sock);
	return 0;
#else
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, if_name, IFNAMSIZ);
	while (ioctl(sock, SIOCGIFADDR, &ifr) == 0) {
		if (ioctl(sock, SIOCDIFADDR, &ifr) < 0)
			break;
		memset(&ifr, 0, sizeof(ifr));
		strlcpy(ifr.ifr_name, if_name, IFNAMSIZ);
	}

	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, if_name, IFNAMSIZ);

	localaddr.sin_len = sizeof(localaddr);
	memcpy(&ifra.ifra_addr, &localaddr, sizeof(localaddr));
	peeraddr.sin_len = sizeof(peeraddr);
	memcpy(&ifra.ifra_dstaddr, &peeraddr, sizeof(peeraddr));
	maskaddr.sin_len = sizeof(maskaddr);
	memcpy(&ifra.ifra_mask, &maskaddr, sizeof(maskaddr));

	if (ioctl(sock, SIOCAIFADDR, &ifra) < 0) {
		perror("tun_setip: ioctl SIOCAIFADDR failed");
		close(sock);
		return 1;
	}

	close(sock);
	return tun_add_route(&localaddr, &maskaddr);
#endif
#endif
}

int
tun_setmtu(const unsigned mtu)
{
	int sock;
	struct ifreq ifr;

	if (mtu <= 200 || mtu > 1500) {
		warnx("tun_setmtu: MTU out of range: %u\n", mtu);
		return 1;
	}

	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0) {
		perror("tun_setmtu: socket creation failed");
		return 1;
	}

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, if_name, IFNAMSIZ);
	ifr.ifr_mtu = mtu;

	ui_log("Setting MTU of %s to %u\n", if_name, mtu);
	if (ioctl(sock, SIOCSIFMTU, &ifr) < 0) {
		perror("tun_setmtu: ioctl SIOCSIFMTU failed");
		close(sock);
		return 1;
	}

	close(sock);
	return 0;
}

void
tun_flush_rx(sock_t tun_fd)
{
	(void)tun_fd;
#ifndef OS_HAIKU
	ssize_t len;
	char buffer[4096];

	do {
		len = read(tun_fd, buffer, sizeof(buffer));
	} while (len > 0);
#endif
}
