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

#ifndef __DNS_H__
#define __DNS_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "common.h"

#ifndef OS_WINDOWS
#include <arpa/nameser.h>
#endif

typedef enum {
	QR_QUERY = 0,
	QR_ANSWER = 1
} qr_t;

#define DNS_PORT 53

#define DNS_MSG_NAME_SIZE 256

struct dns_msg {
	char name[DNS_MSG_NAME_SIZE];
	unsigned short type;
	unsigned short rcode;
	unsigned short rtype;
	unsigned short id;
	struct udp_addr address;
	struct udp_addr address2;
	unsigned short id2;
	bool edns0;
	bool aa;
	bool rd;
	bool ra;
};

#define T_PRIVATE 65399
/* Undefined RR type; "private use" range, see
 * http://www.bind9.net/dns-parameters */
#define T_UNSET 65432
/* Unused RR type, never actually sent */

int dns_encode(char *, size_t, struct dns_msg *, qr_t, const char *, size_t);
int dns_encode_ns_response(char *buf, size_t buflen, struct dns_msg *q,
			   int topdomain_offset, struct sockaddr *address);
int dns_encode_standard_response(char *buf, size_t buflen, struct dns_msg *q,
				 struct sockaddr *address);
int dns_encode_soa(char *buf, size_t buflen, struct dns_msg *q,
		   const char *zone, int rcode);
unsigned short dns_get_id(char *packet, size_t packetlen);

int dns_decode_query(struct dns_msg *q, char *packet, size_t packetlen);
int dns_decode_answer(char *buf, size_t buflen, struct dns_msg *q,
                      unsigned short expected_type,
                      char *packet, size_t packetlen);

#endif /* _DNS_H_ */
