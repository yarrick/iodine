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

#include <sys/types.h>
#ifndef OS_WINDOWS
#include <sys/socket.h>
#include <netinet/in.h>
#endif
#include <sys/stat.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <check.h>

#include "src/common.h"
#include "src/encoding.h"
#include "src/dns.h"
#include "src/read.h"
#include "test_main.h"

START_TEST(test_read_putshort)
{
	unsigned short k;
	unsigned short l;
	char* p;
	int i;

	for (i = 0; i < 65536; i++) {
		p = (char*)&k;
		putshort(&p, i);
		if (ntohs(k) != i)
			ck_assert_int_eq(ntohs(k), i);

		p = (char*)&k;
		readshort(&p, &l);
		if (l != i)
			ck_assert_int_eq(l, i);
	}
}
END_TEST

START_TEST(test_read_putlong)
{
	uint32_t k;
	uint32_t l;
	char* p;
	unsigned int i;
	unsigned int j;

	for (i = 0; i < 32; i++) {
		p = (char*)&k;
		j = 0xfLL << i;
		putlong(&p, j);
		ck_assert_int_eq(ntohl(k), j);

		p = (char*)&k;
		readlong(&p, &l);
		ck_assert_int_eq(l, j);
	}
}
END_TEST

START_TEST(test_read_name_empty_loop)
{
	unsigned char emptyloop[] = {
		'A', 'A', 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01 };
	char buf[1024];
	char *data;
	int rv;

	memset(buf, '@', sizeof(buf));
	data = (char*) emptyloop + sizeof(HEADER);
	buf[1023] = 'A';
	rv = readname((char *) emptyloop, sizeof(emptyloop), &data, buf, 1023);
	ck_assert_int_eq(rv, 0);
	ck_assert_int_eq(buf[0], '\0');
	ck_assert_int_eq(buf[1023], 'A');
}
END_TEST

START_TEST(test_read_name_inf_loop)
{
	unsigned char infloop[] = {
		'A', 'A', 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 'A', 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01 };
	char buf[1024];
	char *data;
	int rv;

	memset(buf, '@', sizeof(buf));
	data = (char*) infloop + sizeof(HEADER);
	rv = readname((char*) infloop, sizeof(infloop), &data, buf, 4);
	ck_assert_int_eq(rv, 0);
	ck_assert_str_eq(buf, "A.");
	ck_assert_int_eq(buf[4], '@');

	memset(buf, '@', sizeof(buf));
	data = (char*) infloop + sizeof(HEADER);
	rv = readname((char*) infloop, sizeof(infloop), &data, buf, 256);
	ck_assert_int_eq(rv, 0);
	ck_assert_str_eq(buf, "A.");
	ck_assert_int_eq(buf[256], '@');
}
END_TEST

START_TEST(test_read_name_longname)
{
	unsigned char longname[] =
		"AA\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
		"\x3FzBCDEFGHIJKLMNOPQURSTUVXYZ0123456789abcdefghijklmnopqrstuvxyzAA"
		"\x3FzBCDEFGHIJKLMNOPQURSTUVXYZ0123456789abcdefghijklmnopqrstuvxyzAA"
		"\x3FzBCDEFGHIJKLMNOPQURSTUVXYZ0123456789abcdefghijklmnopqrstuvxyzAA"
		"\x3FzBCDEFGHIJKLMNOPQURSTUVXYZ0123456789abcdefghijklmnopqrstuvxyzAA"
		"\x3FzBCDEFGHIJKLMNOPQURSTUVXYZ0123456789abcdefghijklmnopqrstuvxyzAA"
		"\x3FzBCDEFGHIJKLMNOPQURSTUVXYZ0123456789abcdefghijklmnopqrstuvxyzAA"
		"\x00\x00\x01\x00\x01";
	char buf[1024];
	char *data;
	int rv;

	memset(buf, '@', sizeof(buf));
	data = (char*) longname + sizeof(HEADER);
	rv = readname((char*) longname, sizeof(longname), &data, buf, 256);
	ck_assert_int_eq(rv, 0);
	ck_assert_int_eq(buf[255], '\0');
	ck_assert_int_eq(buf[256], '@');
}
END_TEST

START_TEST(test_read_name_onejump)
{
	unsigned char onejump[] =
		"AA\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
		"\x02hh\xc0\x15\x00\x01\x00\x01\x05zBCDE\x00";
	char buf[1024];
	char *data;
	int rv;

	memset(buf, '@', sizeof(buf));
	data = (char*) onejump + sizeof(HEADER);
	rv = readname((char*) onejump, sizeof(onejump), &data, buf, 256);
	ck_assert_int_eq(rv, 9);
	ck_assert_str_eq(buf, "hh.zBCDE");
}
END_TEST

START_TEST(test_read_name_endjump)
{
	/* Declare as array to not get zero-terminating byte added */
	unsigned char onejump[] = {
		'A', 'A', 0x81, 0x0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 'h', 'h', 0x05, 'z', 'B', 'C', 'D', 'E', 0x00, 0xc0, 0x0c
	};
	char buf[1024];
	char *data;
	int rv;

	memset(buf, '@', sizeof(buf));
	data = (char*) onejump + sizeof(HEADER) + 10;
	rv = readname((char*) onejump, sizeof(onejump), &data, buf, 256);
	ck_assert_int_eq(rv, 9);
	ck_assert_str_eq(buf, "hh.zBCDE");
}
END_TEST

START_TEST(test_read_name_badjump_start)
{
	unsigned char badjump[] = {
		'A', 'A', 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xfe, 0xcc, 0x00, 0x01, 0x00, 0x01 };
	unsigned char *jumper;
	char buf[1024];
	char *data;
	int rv;

	/* This test uses malloc to cause segfault if jump is executed */
	memset(buf, '@', sizeof(buf));
	jumper = malloc(sizeof(badjump));
	if (jumper) {
		memcpy(jumper, badjump, sizeof(badjump));
		data = (char*) jumper + sizeof(HEADER);
		rv = readname((char*) jumper, sizeof(badjump), &data, buf, 256);

		ck_assert_int_eq(rv, 0);
		ck_assert_int_eq(buf[0], 0);
	}
	free(jumper);
}
END_TEST

START_TEST(test_read_name_badjump_second)
{
	unsigned char badjump2[] = {
		'A', 'A', 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 'B', 'A', 0xfe, 0xcc, 0x00, 0x01, 0x00, 0x01 };
	unsigned char *jumper;
	char buf[1024];
	char *data;
	int rv;

	/* This test uses malloc to cause segfault if jump is executed */
	memset(buf, '@', sizeof(buf));
	jumper = malloc(sizeof(badjump2));
	if (jumper) {
		memcpy(jumper, badjump2, sizeof(badjump2));
		data = (char*) jumper + sizeof(HEADER);
		rv = readname((char*) jumper, sizeof(badjump2), &data, buf, 256);

		ck_assert_int_eq(rv, 0);
		ck_assert_str_eq("BA.", buf);
	}
	free(jumper);
}
END_TEST

START_TEST(test_read_name_truncated_label)
{
	/* Label length byte claims 18 bytes but the packet ends after the
	   first data byte. */
	unsigned char p[] = {
		'A', 'A', 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x12, 'a' };
	char *pm;
	char buf[256];
	char *data;
	int rv;

	pm = malloc(sizeof(p) + 8);
	if (pm) {
		memset(buf, '@', sizeof(buf));
		memset(pm, 0, sizeof(p) + 8);
		memcpy(pm, p, sizeof(p));
		data = (char *) pm + sizeof(HEADER);
		rv = readname((char *) pm, sizeof(p), &data, buf, 255);
		ck_assert_int_eq(rv, 0);
		ck_assert_msg(buf[255] == '@', "readname ran past its bounds");
		ck_assert_str_eq("a", buf);
		free(pm);
	}
}
END_TEST

START_TEST(test_read_name_ptr_at_packet_end)
{
	/* Compression pointer as the very last byte of the packet (no low
	   byte present). */
	unsigned char p[] = {
		'A', 'A', 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0 };
	char *pm = malloc(sizeof(p) + 8);
	char buf[256];
	char *data;
	int rv;

	if (pm) {
		memset(buf, '@', sizeof(buf));
		memset(pm, 0, sizeof(p) + 8);
		memcpy(pm, p, sizeof(p));
		data = (char *) pm + sizeof(HEADER);
		rv = readname((char *) pm, sizeof(p), &data, buf, 256);
		ck_assert_int_eq(rv, 0);
		ck_assert_str_eq("", buf);
		free(pm);
	}
}
END_TEST

START_TEST(test_read_name_ptr_out_of_range)
{
	/* Compression pointer with both bytes present but an offset far
	   outside the packet. Rejected as a bad jump (rv == 0). */
	unsigned char p[] = {
		'A', 'A', 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x0e }; /* both pointer bytes present, offset (0x0E0E) is out of range */
	char *pm = malloc(sizeof(p) + 8);
	char buf[256];
	char *data;
	int rv;

	if (pm) {
		memset(buf, '@', sizeof(buf));
		memset(pm, 0, sizeof(p) + 8);
		memcpy(pm, p, sizeof(p));
		data = (char *) pm + sizeof(HEADER);
		rv = readname((char *) pm, sizeof(p), &data, buf, 256);
		ck_assert_int_eq(rv, 0);
		ck_assert_int_eq(buf[0], '\0');
		free(pm);
	}
}
END_TEST

START_TEST(test_read_name_invalid_label_type)
{
	/* RFC 1035 reserves label length prefixes 01xxxxxx (0x40..0x7f) and
	 * 10xxxxxx (0x80..0xbf); both must be rejected by readname(). */
	unsigned char p[256];
	unsigned char *q = p + sizeof(HEADER);
	char buf[256];
	char *data;

	memset(p, 'a', sizeof(p));
	q[0] = 0x81;
	q[1 + 0x81] = 0x00;
	data = (char *) q;
	ck_assert_int_eq(readname((char *) p, sizeof(p), &data, buf, sizeof(buf)), 0);

	q[0] = 0x41;
	q[1 + 0x41] = 0x00;
	data = (char *) q;
	ck_assert_int_eq(readname((char *) p, sizeof(p), &data, buf, sizeof(buf)), 0);
}
END_TEST

START_TEST(test_putname)
{
	char out[] = "\x06" "BADGER\x06" "BADGER\x04" "KRYO\x02" "SE\x00";
	char buf[256];
	char *domain = "BADGER.BADGER.KRYO.SE";
	char *b;
	int ret;

	memset(buf, 0, sizeof(buf));
	b = buf;
	ret = putname(&b, 256, domain);

	ck_assert_int_eq(ret, strlen(domain) + 1);
	ck_assert_str_eq(buf, out);
}
END_TEST

START_TEST(test_putname_nodot)
{
	char buf[256];
	char *nodot =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ"
		"ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ";
	char *b;
	int ret;

	memset(buf, 0, sizeof(buf));
	b = buf;
	ret = putname(&b, 256, nodot);

	ck_assert_int_eq(ret, -1);
	ck_assert_ptr_eq(b, buf);
}
END_TEST

START_TEST(test_putname_toolong)
{
	char buf[256];
	char *toolong =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ.ABCDEFGHIJKLMNOPQRSTUVWXYZ."
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ.ABCDEFGHIJKLMNOPQRSTUVWXYZ."
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ.ABCDEFGHIJKLMNOPQRSTUVWXYZ."
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ.ABCDEFGHIJKLMNOPQRSTUVWXYZ."
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ.ABCDEFGHIJKLMNOPQRSTUVWXYZ."
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ.ABCDEFGHIJKLMNOPQRSTUVWXYZ.";
	char *b;
	int ret;

	memset(buf, 0, sizeof(buf));
	b = buf;
	ret = putname(&b, 256, toolong);

	ck_assert_int_eq(ret, -1);
	ck_assert_ptr_eq(b, buf);
}
END_TEST

START_TEST(test_putname_overflow)
{
	char buf[64];
	char *b;
	int ret;

	/* Label length equals remaining space: left -= (word_len + 1) underflows
	 * and allows all subsequent labels to be written past buflen. */
	memset(buf, '@', sizeof(buf));
	b = buf;
	ret = putname(&b, 5, "abcde.fghij.klmno");
	ck_assert_int_eq(ret, -1);
	ck_assert_ptr_eq(b, buf);
	ck_assert_int_eq(buf[5], '@');

	/* Label + length byte fills buflen exactly, leaving no room for the
	 * terminating NUL byte (would write 1 byte past buflen). */
	memset(buf, '@', sizeof(buf));
	b = buf;
	ret = putname(&b, 6, "abcde");
	ck_assert_int_eq(ret, -1);
	ck_assert_ptr_eq(b, buf);
	ck_assert_int_eq(buf[6], '@');
}
END_TEST


TCase *
test_create(void)
{
	TCase *tc;

	tc = tcase_create("Read");
	tcase_add_test(tc, test_read_putshort);
	tcase_add_test(tc, test_read_putlong);
	tcase_add_test(tc, test_read_name_empty_loop);
	tcase_add_test(tc, test_read_name_inf_loop);
	tcase_add_test(tc, test_read_name_longname);
	tcase_add_test(tc, test_read_name_onejump);
	tcase_add_test(tc, test_read_name_endjump);
	tcase_add_test(tc, test_read_name_badjump_start);
	tcase_add_test(tc, test_read_name_badjump_second);
	tcase_add_test(tc, test_read_name_truncated_label);
	tcase_add_test(tc, test_read_name_ptr_at_packet_end);
	tcase_add_test(tc, test_read_name_ptr_out_of_range);
	tcase_add_test(tc, test_read_name_invalid_label_type);
	tcase_add_test(tc, test_putname);
	tcase_add_test(tc, test_putname_nodot);
	tcase_add_test(tc, test_putname_toolong);
	tcase_add_test(tc, test_putname_overflow);

	return tc;
}
