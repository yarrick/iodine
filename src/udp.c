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

#include "config.h"

#include <string.h>
#include <unistd.h>

#ifdef OS_WINDOWS
#include <winsock2.h>
#include <mswsock.h>
#include <windows.h>
#define CMSG_DATA WSA_CMSG_DATA
static LPFN_WSARECVMSG wsa_recvmsg = NULL;
#else
#include <err.h>
#include <errno.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

#include "common.h"
#include "compat.h"
#include "sock.h"
#include "ui.h"
#include "udp.h"

sock_t
open_udp_client(int addr_family)
{
	int flag;
	sock_t fd;

	if ((fd = socket(addr_family, SOCK_DGRAM, IPPROTO_UDP)) == INVALID_SOCK) {
		return INVALID_SOCK;
	}

	flag = 1;
	sock_set_close_on_exec(fd);

	if (addr_family == AF_INET6) {
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const void*) &flag, sizeof(flag));
#ifdef IPV6_RECVPKTINFO
		setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, (const void*) &flag, sizeof(flag));
#endif
#ifdef IPV6_PKTINFO
		setsockopt(fd, IPPROTO_IPV6, IPV6_PKTINFO, (const void*) &flag, sizeof(flag));
#endif
	}
	if (addr_family == AF_INET) {
#ifdef DSTADDR_SOCKOPT
		/* To get destination address from each UDP datagram, see read_dns() */
		setsockopt(fd, IPPROTO_IP, DSTADDR_SOCKOPT, (const void*) &flag, sizeof(flag));
#endif

#ifdef IP_OPT_DONT_FRAG
		/* Set dont-fragment ip header flag */
		flag = DONT_FRAG_VALUE;
		setsockopt(fd, IPPROTO_IP, IP_OPT_DONT_FRAG, (const void*) &flag, sizeof(flag));
#endif
	}

#ifdef OS_WINDOWS
	if (wsa_recvmsg == NULL) {
		GUID guid = WSAID_WSARECVMSG;
		DWORD bytes = 0;
		WSAIoctl(fd, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid),
			 &wsa_recvmsg, sizeof(wsa_recvmsg), &bytes, NULL, NULL);
	}
#endif

	return fd;
}

sock_t
open_udp(struct net_addr *addr)
{
	struct sockaddr_storage *sockaddr = &addr->addr;
	int flag;
	int port;
	sock_t fd;

	if ((fd = open_udp_client(sockaddr->ss_family)) == INVALID_SOCK) {
		err(1, "socket");
	}

	port = (sockaddr->ss_family == AF_INET6)
		? ((struct sockaddr_in6 *) sockaddr)->sin6_port
		: ((struct sockaddr_in *) sockaddr)->sin_port;

	if (port != 0) {
		flag = 1;
#if HAVE_SO_REUSEPORT
		setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, (const void*) &flag, sizeof(flag));
#endif
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const void*) &flag, sizeof(flag));
	}

	if (bind(fd, (struct sockaddr*) sockaddr, addr->addrlen) < 0)
		err(1, "bind() to %s", format_addr(addr));

	ui_log("Opened IPv%d UDP socket\n", sockaddr->ss_family == AF_INET6 ? 6 : 4);

	return fd;
}

sock_t
open_udp_from_host(char *host, int port, int addr_family, int flags)
{
	struct net_addr addr;
	int res;

	res = get_addr(host, port, addr_family, flags, &addr);
	if (res)
		return INVALID_SOCK;

	return open_udp(&addr);
}

void
close_udp(sock_t fd)
{
#ifdef OS_WINDOWS
	closesocket(fd);
#else
	close(fd);
#endif
}

static struct in_addr
get_v4_dstaddr(struct cmsghdr *cmsg)
{
#ifdef IP_PKTINFO
	struct in_pktinfo *pktinfo = (struct in_pktinfo *) CMSG_DATA(cmsg);
	return pktinfo->ipi_addr;
#else
	return *(struct in_addr *) CMSG_DATA(cmsg);
#endif
}

#ifdef SRCADDR_SOCKOPT
static socklen_t
set_v4_srcaddr(struct cmsghdr *cmsg, struct in_addr addr)
{
	cmsg->cmsg_level = IPPROTO_IP;
	cmsg->cmsg_type = SRCADDR_SOCKOPT;
#ifdef IP_PKTINFO
	struct in_pktinfo *pktinfo = (struct in_pktinfo *) CMSG_DATA(cmsg);
	cmsg->cmsg_len = CMSG_LEN(sizeof(*pktinfo));
	pktinfo->ipi_spec_dst = addr;
	pktinfo->ipi_addr = addr;
	return CMSG_SPACE(sizeof(*pktinfo));
#else
	cmsg->cmsg_len = CMSG_LEN(sizeof(addr));
	*(struct in_addr *) CMSG_DATA(cmsg) = addr;
	return CMSG_SPACE(sizeof(addr));
#endif
}
#endif

int
read_udp(sock_t fd, char *packet, size_t packetlen, struct udp_addr *addr)
{
	socklen_t addrlen = sizeof(struct sockaddr_storage);
	int r;
	char control[CMSG_SPACE(sizeof (struct in6_pktinfo))];
	struct cmsghdr *cmsg;

	memset(control, 0, sizeof(control));
	memset(&addr->remote, 0, sizeof(addr->remote));
#ifndef OS_WINDOWS
	struct msghdr msg;
	struct iovec iov;

	iov.iov_base = packet;
	iov.iov_len = packetlen;

	memset(&msg, 0, sizeof(msg));
	msg.msg_name = (caddr_t) &addr->remote.addr;
	msg.msg_namelen = (unsigned) addrlen;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control;
	msg.msg_controllen = sizeof(control);
	msg.msg_flags = 0;

	r = recvmsg(fd, &msg, 0);
	addrlen = msg.msg_namelen;
#else
	WSAMSG msg;
	WSABUF iov;
	DWORD recvd = 0;

	iov.buf = packet;
	iov.len = packetlen;

	memset(&msg, 0, sizeof(msg));
	msg.name = (LPSOCKADDR) &addr->remote.addr;
	msg.namelen = addrlen;
	msg.lpBuffers = &iov;
	msg.dwBufferCount = 1;
	msg.Control.buf = control;
	msg.Control.len = sizeof(control);

	if (wsa_recvmsg != NULL &&
	    wsa_recvmsg(fd, &msg, &recvd, NULL, NULL) == 0) {
		r = recvd;
		addrlen = msg.namelen;
	} else {
		r = -1;
	}
#endif /* !OS_WINDOWS */
	if (r < 0) {
		warn("read_udp");
		return r;
	}
	addr->remote.addrlen = addrlen;

	memset(&addr->local.addr, 0, sizeof(addr->local.addr));
	addr->local.addrlen = sizeof(addr->local.addr);
	/* Read destination IP address */
	for (cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL;
		cmsg = CMSG_NXTHDR(&msg, cmsg)) {

		if (cmsg->cmsg_len == 0)
			break;

		if (cmsg->cmsg_level == IPPROTO_IP &&
		    cmsg->cmsg_type == DSTADDR_SOCKOPT) {
			struct sockaddr_in *inaddr = (struct sockaddr_in *) &addr->local.addr;
			inaddr->sin_family = AF_INET;
			inaddr->sin_addr = get_v4_dstaddr(cmsg);
			addr->local.addrlen = sizeof(*inaddr);
			break;
		}
		if (cmsg->cmsg_level == IPPROTO_IPV6 &&
		    cmsg->cmsg_type == IPV6_PKTINFO) {
			struct in6_pktinfo *pktinfo;
			struct sockaddr_in6 *in6addr = (struct sockaddr_in6 *) &addr->local.addr;
			pktinfo = (struct in6_pktinfo *) CMSG_DATA(cmsg);
			in6addr->sin6_family = AF_INET6;
			memcpy(&in6addr->sin6_addr, &pktinfo->ipi6_addr, sizeof(struct in6_addr));
			addr->local.addrlen = sizeof(*in6addr);
			break;
		}
	}

	return r;
}

/* Send data to addr->remote, using addr->local as source address */
int
send_udp(sock_t fd, const char *packet, size_t packetlen, struct udp_addr *addr)
{
	int r;
#ifndef OS_WINDOWS
	char control[CMSG_SPACE(sizeof (struct in6_pktinfo))];
	struct msghdr msg;
	struct iovec iov;
	struct cmsghdr *cmsg;

	iov.iov_base = (void *) packet;
	iov.iov_len = packetlen;

	memset(&msg, 0, sizeof(msg));
	msg.msg_name = (caddr_t) &addr->remote.addr;
	msg.msg_namelen = addr->remote.addrlen;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	memset(control, 0, sizeof(control));
	msg.msg_control = control;
	msg.msg_controllen = sizeof(control);

	cmsg = CMSG_FIRSTHDR(&msg);
#ifdef SRCADDR_SOCKOPT
	if (addr->local.addr.ss_family == AF_INET) {
		struct sockaddr_in *inaddr = (struct sockaddr_in *) &addr->local.addr;
		msg.msg_controllen = set_v4_srcaddr(cmsg, inaddr->sin_addr);
	} else
#endif
	if (addr->local.addr.ss_family == AF_INET6) {
		struct sockaddr_in6 *in6addr = (struct sockaddr_in6 *) &addr->local.addr;
		struct in6_pktinfo *pktinfo = (struct in6_pktinfo *) CMSG_DATA(cmsg);
		cmsg->cmsg_level = IPPROTO_IPV6;
		cmsg->cmsg_type = IPV6_PKTINFO;
		cmsg->cmsg_len = CMSG_LEN(sizeof(*pktinfo));
		memcpy(&pktinfo->ipi6_addr, &in6addr->sin6_addr, sizeof(struct in6_addr));
		msg.msg_controllen = CMSG_SPACE(sizeof(*pktinfo));
	} else {
		msg.msg_control = NULL;
		msg.msg_controllen = 0;
	}

	r = sendmsg(fd, &msg, 0);
	if (r < 0 && msg.msg_controllen && (errno == EINVAL || errno == EADDRNOTAVAIL)) {
		/* Retry without setting source address */
		msg.msg_control = NULL;
		msg.msg_controllen = 0;
		r = sendmsg(fd, &msg, 0);
	}
#else
	r = sendto(fd, packet, packetlen, 0, (struct sockaddr *) &addr->remote.addr, addr->remote.addrlen);
#endif /* !OS_WINDOWS */
	if (r < 0) {
		warn("send_udp");
	}
	return r;
}

