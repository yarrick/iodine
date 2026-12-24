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
#include "src/compat.h"
#include "src/common.h"
#include "test_main.h"

#include <check.h>
#include <ctype.h>
#include <locale.h>
#include <stdio.h>
#ifdef OS_WINDOWS
#include "src/windows_dns.h"
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#endif

START_TEST(test_topdomain_ok)
{
	char *error = NULL;

	ck_assert_int_eq(check_topdomain("foo.0123456789.qwertyuiop.asdfghjkl.zxcvbnm.com", 0, &error), 0);
	ck_assert_ptr_null(error);
	/* Allowing wildcard */
	ck_assert_int_eq(check_topdomain("foo.0123456789.qwertyuiop.asdfghjkl.zxcvbnm.com", 1, &error), 0);
	ck_assert_ptr_null(error);

	/* Not allowed to start with dot */
	ck_assert_int_ne(check_topdomain(".foo.0123456789.qwertyuiop.asdfghjkl.zxcvbnm.com", 0, &error), 0);
	ck_assert_str_eq("Starts with a dot", error);

	/* Test missing error msg ptr */
	ck_assert_int_ne(check_topdomain(".foo", 0, NULL), 0);
}
END_TEST

START_TEST(test_topdomain_length)
{
	char *error;

	/* Test empty and too short */
	ck_assert_int_ne(check_topdomain("", 0, &error), 0);
	ck_assert_str_eq("Too short (< 3)", error);
	error = NULL;
	ck_assert_int_ne(check_topdomain("a", 0, &error), 0);
	ck_assert_str_eq("Too short (< 3)", error);
	error = NULL;
	ck_assert_int_ne(check_topdomain(".a", 0, &error), 0);
	ck_assert_str_eq("Too short (< 3)", error);
	error = NULL;
	ck_assert_int_ne(check_topdomain("a.", 0, &error), 0);
	ck_assert_str_eq("Too short (< 3)", error);
	error = NULL;
	ck_assert_int_ne(check_topdomain("ab", 0, &error), 0);
	ck_assert_str_eq("Too short (< 3)", error);
	error = NULL;
	ck_assert_int_eq(check_topdomain("a.b", 0, &error), 0);

	/* Test too long (over 128, need rest of space for data) */
	ck_assert_int_ne(check_topdomain(
		"abcd12345.abcd12345.abcd12345.abcd12345.abcd12345."
		"abcd12345.abcd12345.abcd12345.abcd12345.abcd12345."
		"abcd12345.abcd12345.foo129xxx", 0, &error), 0);
	ck_assert_str_eq("Too long (> 128)", error);
	ck_assert_int_eq(check_topdomain(
		"abcd12345.abcd12345.abcd12345.abcd12345.abcd12345."
		"abcd12345.abcd12345.abcd12345.abcd12345.abcd12345."
		"abcd12345.abcd12345.foo128xx", 0, &error), 0);
}
END_TEST

START_TEST(test_topdomain_chunks)
{
	char *error;

	/* Must have at least one dot */
	ck_assert_int_eq(check_topdomain("abcde.gh", 0, &error), 0);
	ck_assert_int_ne(check_topdomain("abcdefgh", 0, &error), 0);
	ck_assert_str_eq("No dots", error);

	/* Not two consecutive dots */
	ck_assert_int_ne(check_topdomain("abc..defgh", 0, &error), 0);
	ck_assert_str_eq("Consecutive dots", error);

	/* Not end with a dots */
	ck_assert_int_ne(check_topdomain("abc.defgh.", 0, &error), 0);
	ck_assert_str_eq("Ends with a dot", error);

	/* No chunk longer than 63 chars */
	ck_assert_int_eq(check_topdomain("123456789012345678901234567890"
		"123456789012345678901234567890333.com", 0, &error), 0);
	ck_assert_int_ne(check_topdomain("123456789012345678901234567890"
		"1234567890123456789012345678904444.com", 0, &error), 0);
	ck_assert_str_eq("Too long domain part (> 63)", error);

	ck_assert_int_eq(check_topdomain("abc.123456789012345678901234567890"
		"123456789012345678901234567890333.com", 0, &error), 0);
	ck_assert_int_ne(check_topdomain("abc.123456789012345678901234567890"
		"1234567890123456789012345678904444.com", 0, &error), 0);
	ck_assert_str_eq("Too long domain part (> 63)", error);

	ck_assert_int_eq(check_topdomain("abc.123456789012345678901234567890"
		"123456789012345678901234567890333", 0, &error), 0);
	ck_assert_int_ne(check_topdomain("abc.123456789012345678901234567890"
		"1234567890123456789012345678904444", 0, &error), 0);
	ck_assert_str_eq("Too long domain part (> 63)", error);
}
END_TEST

START_TEST(test_topdomain_wild)
{
	char *error = NULL;

	ck_assert_int_eq(check_topdomain("*.a", 0, &error), 1);
	ck_assert_str_eq("Contains illegal character (allowed: [a-zA-Z0-9-.])", error);
	error = NULL;
	ck_assert_int_eq(check_topdomain("*.a", 1, &error), 0);
	ck_assert_ptr_null(error);

	ck_assert_int_eq(check_topdomain("b*.a", 0, &error), 1);
	ck_assert_str_eq("Contains illegal character (allowed: [a-zA-Z0-9-.])", error);
	error = NULL;
	ck_assert_int_eq(check_topdomain("b*.a", 1, &error), 1);
	ck_assert_str_eq("Wildcard (*) only allowed as first char", error);

	ck_assert_int_eq(check_topdomain("*b.a", 0, &error), 1);
	ck_assert_str_eq("Contains illegal character (allowed: [a-zA-Z0-9-.])", error);
	error = NULL;
	ck_assert_int_eq(check_topdomain("*b.a", 1, &error), 1);
	ck_assert_str_eq("Wildcard (*) must be followed by dot", error);

	ck_assert_int_eq(check_topdomain("*.*.a", 0, &error), 1);
	ck_assert_str_eq("Contains illegal character (allowed: [a-zA-Z0-9-.])", error);
	error = NULL;
	ck_assert_int_eq(check_topdomain("*.*.a", 1, &error), 1);
	ck_assert_str_eq("Wildcard (*) only allowed as first char", error);
}
END_TEST

START_TEST(test_query_datalen)
{
	char *topdomain = "r.foo.com";
	/* With data */
	ck_assert_int_eq(query_datalen("foobar.r.foo.com", topdomain), 7);
	ck_assert_int_eq(query_datalen("foobar.r.FoO.Com", topdomain), 7);
	ck_assert_int_eq(query_datalen("foo.bar.r.FoO.Com", topdomain), 8);
	ck_assert_int_eq(query_datalen(".r.foo.com", topdomain), 1);
	/* Without data */
	ck_assert_int_eq(query_datalen("r.foo.com", topdomain), 0);
	ck_assert_int_eq(query_datalen("R.foo.com", topdomain), 0);
	/* Shorter query name */
	ck_assert_int_eq(query_datalen("foo.com", topdomain), -1);
	/* Mismatched query name */
	ck_assert_int_eq(query_datalen("b.foo.com", topdomain), -1);
	ck_assert_int_eq(query_datalen("*.foo.com", topdomain), -1);
	/* Query name overlaps topdomain, but is longer */
	ck_assert_int_eq(query_datalen("bar.foo.com", topdomain), -1);
}
END_TEST

START_TEST(test_query_datalen_wild)
{
	char *topdomain = "*.foo.com";
	/* With data */
	ck_assert_int_eq(query_datalen("foobar.a.foo.com", topdomain), 7);
	ck_assert_int_eq(query_datalen("foobar.r.FoO.Com", topdomain), 7);
	ck_assert_int_eq(query_datalen("foo.bar.r.FoO.Com", topdomain), 8);
	ck_assert_int_eq(query_datalen("foo.Ab.foo.cOm", topdomain), 4);
	ck_assert_int_eq(query_datalen("foo.Abcd.Foo.com", topdomain), 4);
	ck_assert_int_eq(query_datalen("***.STARs.foo.com", topdomain), 4);
	ck_assert_int_eq(query_datalen(".a.foo.com", topdomain), 1);
	ck_assert_int_eq(query_datalen(".ab.foo.com", topdomain), 1);
	/* Without data */
	ck_assert_int_eq(query_datalen("rr.foo.com", topdomain), 0);
	ck_assert_int_eq(query_datalen("b.foo.com", topdomain), 0);
	ck_assert_int_eq(query_datalen("B.foo.com", topdomain), 0);
	/* Shorter query name */
	ck_assert_int_eq(query_datalen("foo.com", topdomain), -1);
	/* Wildcard part of query name matching topdomain */
	ck_assert_int_eq(query_datalen("aa.*.foo.com", topdomain), -1);
	/* Mismatched query name */
	ck_assert_int_eq(query_datalen("bar.r.boo.com", topdomain), -1);
}
END_TEST

START_TEST(test_build_netmask)
{
	struct in_addr mask;
	char *formatted;

	ck_assert_int_ne(build_netmask(-1, &mask), 0);
	ck_assert_int_ne(build_netmask(0, &mask), 0);

	ck_assert_int_eq(build_netmask(1, &mask), 0);
	ck_assert_int_eq(mask.s_addr, htonl(0x80000000));
	formatted = format_inaddr(&mask);
	ck_assert_str_eq(formatted, "128.0.0.0");

	ck_assert_int_eq(build_netmask(2, &mask), 0);
	ck_assert_int_eq(mask.s_addr, htonl(0xc0000000));
	formatted = format_inaddr(&mask);
	ck_assert_str_eq(formatted, "192.0.0.0");

	ck_assert_int_eq(build_netmask(24, &mask), 0);
	ck_assert_int_eq(mask.s_addr, htonl(0xffffff00));
	formatted = format_inaddr(&mask);
	ck_assert_str_eq(formatted, "255.255.255.0");

	ck_assert_int_eq(build_netmask(25, &mask), 0);
	ck_assert_int_eq(mask.s_addr, htonl(0xffffff80));
	formatted = format_inaddr(&mask);
	ck_assert_str_eq(formatted, "255.255.255.128");

	ck_assert_int_eq(build_netmask(26, &mask), 0);
	ck_assert_int_eq(mask.s_addr, htonl(0xffffffc0));
	formatted = format_inaddr(&mask);
	ck_assert_str_eq(formatted, "255.255.255.192");

	ck_assert_int_eq(build_netmask(27, &mask), 0);
	ck_assert_int_eq(mask.s_addr, htonl(0xffffffe0));
	formatted = format_inaddr(&mask);
	ck_assert_str_eq(formatted, "255.255.255.224");

	ck_assert_int_eq(build_netmask(32, &mask), 0);
	ck_assert_int_eq(mask.s_addr, htonl(0xffffffff));
	formatted = format_inaddr(&mask);
	ck_assert_str_eq(formatted, "255.255.255.255");

	ck_assert_int_ne(build_netmask(33, &mask), 0);
	ck_assert_int_ne(build_netmask(34, &mask), 0);
}
END_TEST

START_TEST(test_parse_format_ipv4)
{
	char *host = "192.168.2.10";
	char *formatted;
	struct net_addr addr;
	struct sockaddr_in *v4addr;

	ck_assert_int_eq(get_addr(host, 53, AF_INET, 0, &addr), 0);
	ck_assert_int_eq(addr.addrlen, sizeof(struct sockaddr_in));

	v4addr = (struct sockaddr_in *) &addr.addr;
	ck_assert_int_eq(v4addr->sin_addr.s_addr, htonl(0xc0a8020a));
	ck_assert_int_eq(v4addr->sin_port, htons(53));

	formatted = format_addr(&addr);
	ck_assert_str_eq(host, formatted);

	formatted = format_inaddr(&v4addr->sin_addr);
	ck_assert_str_eq(host, formatted);
}
END_TEST

START_TEST(test_parse_format_ipv4_listen_all)
{
	char *host = "0.0.0.0";
	char *formatted;
	struct net_addr addr;
	struct sockaddr_in *v4addr;

	ck_assert_int_eq(get_addr(host, 53, AF_INET, 0, &addr), 0);
	ck_assert_int_eq(addr.addrlen, sizeof(struct sockaddr_in));

	v4addr = (struct sockaddr_in *) &addr.addr;
	ck_assert_int_eq(v4addr->sin_addr.s_addr, htonl(0x00000000));
	ck_assert_int_eq(v4addr->sin_port, htons(53));

	formatted = format_addr(&addr);
	ck_assert_str_eq(host, formatted);

	formatted = format_inaddr(&v4addr->sin_addr);
	ck_assert_str_eq(host, formatted);
}
END_TEST

START_TEST(test_parse_format_ipv6)
{
	char *host = "2001:0db8:0505:0::123:0abc";
	char *compact = "2001:db8:505::123:abc";
	unsigned char v6_bits[] = {
		0x20, 0x01, 0x0d, 0xb8, 0x05, 0x05, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x01, 0x23, 0x0a, 0xbc,
	};
	char *formatted;
	struct net_addr addr;
	struct sockaddr_in6 *v6addr;

	ck_assert_int_eq(get_addr(host, 53, AF_UNSPEC, 0, &addr), 0);
	ck_assert_int_eq(addr.addrlen, sizeof(struct sockaddr_in6));

	v6addr = (struct sockaddr_in6 *) &addr.addr;
	ck_assert_mem_eq(&v6addr->sin6_addr, v6_bits, sizeof(v6_bits));
	ck_assert_int_eq(v6addr->sin6_port, htons(53));

	formatted = format_addr(&addr);
	ck_assert_str_eq(compact, formatted);
}
END_TEST

START_TEST(test_parse_format_ipv4_mapped_ipv6)
{
	char *v4mapped = "::FFFF:192.168.2.10";
	char *host = "192.168.2.10";
	unsigned char v6_bits[] = {
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0xff, 0xff, 0xc0, 0xa8, 0x02, 0x0a,
	};
	char *formatted;
	struct net_addr addr;
	struct sockaddr_in6 *v6addr;

	ck_assert_int_eq(get_addr(v4mapped, 53, AF_INET6, 0, &addr), 0);
	ck_assert_int_eq(addr.addrlen, sizeof(struct sockaddr_in6));

	v6addr = (struct sockaddr_in6 *) &addr.addr;
	ck_assert_mem_eq(&v6addr->sin6_addr, v6_bits, sizeof(v6_bits));
	ck_assert_int_eq(v6addr->sin6_port, htons(53));

	/* Format as IPv4 address */
	formatted = format_addr(&addr);
	ck_assert_str_eq(host, formatted);
}
END_TEST

START_TEST(test_get_addr_err)
{
	char *host = "192.168.2.10";
	struct net_addr addr;
	int flags = AI_PASSIVE;

	/* Invalid host */
	ck_assert_int_ne(get_addr(NULL, -1, flags, 0, &addr), 0);
	/* Invalid port */
	ck_assert_int_ne(get_addr(host, -1, flags, 0, &addr), 0);
	/* Invalid flag */
	ck_assert_int_ne(get_addr(host, 53, flags | 0xFFF, 0, &addr), 0);
	/* Invalid addr */
	ck_assert_int_ne(get_addr(host, 53, flags, 0, NULL), 0);
}
END_TEST

START_TEST(test_get_addrs_single)
{
	struct net_addr addrs[4];
	int n;

	memset(addrs, 0, sizeof(addrs));
	n = get_addrs("192.168.2.10", 53, AF_UNSPEC, 0, addrs, 4);
	ck_assert_int_eq(n, 1);
	ck_assert_int_eq(addrs[0].addr.ss_family, AF_INET);
	ck_assert_int_eq(addrs[0].addrlen, sizeof(struct sockaddr_in));
	ck_assert_str_eq(format_addr(&addrs[0]), "192.168.2.10");
	ck_assert_int_eq(addrs[1].addrlen, 0);

	memset(addrs, 0, sizeof(addrs));
	n = get_addrs("2001:db8::1", 53, AF_UNSPEC, 0, addrs, 4);
	ck_assert_int_eq(n, 1);
	ck_assert_int_eq(addrs[0].addr.ss_family, AF_INET6);
	ck_assert_int_eq(addrs[0].addrlen, sizeof(struct sockaddr_in6));
	ck_assert_str_eq(format_addr(&addrs[0]), "2001:db8::1");
	ck_assert_int_eq(addrs[1].addrlen, 0);
}
END_TEST

START_TEST(test_get_addrs_multi)
{
	struct net_addr addrs[4];
	int i, n;

	memset(addrs, 0, sizeof(addrs));
	n = get_addrs(NULL, 53, AF_UNSPEC, AI_PASSIVE, addrs, 4);
	ck_assert_int_ge(n, 1);
	ck_assert_int_le(n, 4);

	for (i = 0; i < n; i++) {
		if (addrs[i].addr.ss_family == AF_INET) {
			struct sockaddr_in *v4 = (struct sockaddr_in *) &addrs[i].addr;
			ck_assert_int_eq(addrs[i].addrlen, sizeof(struct sockaddr_in));
			ck_assert_int_eq(v4->sin_port, htons(53));
		} else {
			struct sockaddr_in6 *v6 = (struct sockaddr_in6 *) &addrs[i].addr;
			ck_assert_int_eq(addrs[i].addr.ss_family, AF_INET6);
			ck_assert_int_eq(addrs[i].addrlen, sizeof(struct sockaddr_in6));
			ck_assert_int_eq(v6->sin6_port, htons(53));
		}
	}

	/* Verify max_out truncation does not write past limit */
	memset(addrs, 0, sizeof(addrs));
	n = get_addrs(NULL, 53, AF_UNSPEC, AI_PASSIVE, addrs, 1);
	ck_assert_int_eq(n, 1);
	ck_assert_int_gt(addrs[0].addrlen, 0);
	ck_assert_int_eq(addrs[1].addrlen, 0);
}
END_TEST

START_TEST(test_get_addrs_err)
{
	struct net_addr addrs[2];

	ck_assert_int_eq(get_addrs("192.168.2.10", 53, AF_INET, 0, NULL, 2), -1);
	ck_assert_int_eq(get_addrs("192.168.2.10", 53, AF_INET, 0, addrs, 0), -1);
	ck_assert_int_eq(get_addrs("192.168.2.10", 53, AF_INET, 0, addrs, -1), -1);
	ck_assert_int_eq(get_addrs("192.168.2.10", -1, AF_INET, 0, addrs, 2), -1);
	ck_assert_int_eq(get_addrs("192.168.2.10", 53, AF_UNSPEC | 0xFFF, 0, addrs, 2), -1);
}
END_TEST

START_TEST(test_net_addr_equal)
{
	struct net_addr v4_a, v4_b, v4_port, v6_a, v6_b, v6_port, unspec;

	ck_assert_int_eq(get_addr("127.0.0.1", 53, AF_INET, 0, &v4_a), 0);
	ck_assert_int_eq(get_addr("127.0.0.2", 53, AF_INET, 0, &v4_b), 0);
	ck_assert_int_eq(get_addr("127.0.0.1", 5353, AF_INET, 0, &v4_port), 0);
	ck_assert_int_eq(get_addr("::1", 53, AF_INET6, 0, &v6_a), 0);
	ck_assert_int_eq(get_addr("::2", 53, AF_INET6, 0, &v6_b), 0);
	ck_assert_int_eq(get_addr("::1", 5353, AF_INET6, 0, &v6_port), 0);
	memset(&unspec, 0, sizeof(unspec));

	ck_assert(net_addr_equal(&v4_a, &v4_a, true));
	ck_assert(!net_addr_equal(&v4_a, &v4_b, false));
	ck_assert(net_addr_equal(&v4_a, &v4_port, false));
	ck_assert(!net_addr_equal(&v4_a, &v4_port, true));

	ck_assert(net_addr_equal(&v6_a, &v6_a, true));
	ck_assert(!net_addr_equal(&v6_a, &v6_b, false));
	ck_assert(net_addr_equal(&v6_a, &v6_port, false));
	ck_assert(!net_addr_equal(&v6_a, &v6_port, true));

	ck_assert(!net_addr_equal(&v4_a, &v6_a, false));
	ck_assert(!net_addr_equal(&unspec, &unspec, false));
}
END_TEST

START_TEST(test_ascii_tolower)
{
    char *locale = setlocale(LC_CTYPE, "C");
    ck_assert_ptr_nonnull(locale);
    for (int c = 0; c < 256; c++) {
        ck_assert_uint_eq(ascii_tolower(c), tolower(c));
    }
}
END_TEST

TCase *
test_create(void)
{
	TCase *tc;
	network_init();

	tc = tcase_create("Common");
	tcase_add_test(tc, test_topdomain_ok);
	tcase_add_test(tc, test_topdomain_length);
	tcase_add_test(tc, test_topdomain_chunks);
	tcase_add_test(tc, test_topdomain_wild);
	tcase_add_test(tc, test_query_datalen);
	tcase_add_test(tc, test_query_datalen_wild);
	tcase_add_test(tc, test_build_netmask);
	tcase_add_test(tc, test_parse_format_ipv4);
	tcase_add_test(tc, test_parse_format_ipv4_listen_all);
	tcase_add_test(tc, test_parse_format_ipv6);
	tcase_add_test(tc, test_parse_format_ipv4_mapped_ipv6);
	tcase_add_test(tc, test_get_addr_err);
	tcase_add_test(tc, test_get_addrs_single);
	tcase_add_test(tc, test_get_addrs_multi);
	tcase_add_test(tc, test_get_addrs_err);
	tcase_add_test(tc, test_net_addr_equal);
	tcase_add_test(tc, test_ascii_tolower);

	return tc;
}
