// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 JohnsterID
//
// Test-only ubus client: invoke OBJECT METHOD [k=v ...] and print the reply as JSON with blobmsg types kept
// ({"t":"int64","v":1}), so a test can check every field against the consumer's blobmsg policy (blobmsg_parse
// drops a field whose type differs). Also prints the ubus status code on failure.
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libubox/blobmsg.h>
#include <libubus.h>

static const char *tname(int t)
{
	switch (t) {
	case BLOBMSG_TYPE_ARRAY: return "array";
	case BLOBMSG_TYPE_TABLE: return "table";
	case BLOBMSG_TYPE_STRING: return "string";
	case BLOBMSG_TYPE_INT64: return "int64";
	case BLOBMSG_TYPE_INT32: return "int32";
	case BLOBMSG_TYPE_INT16: return "int16";
	case BLOBMSG_TYPE_INT8: return "int8";
	default: return "other";
	}
}

static void pjson_str(const char *s)
{
	putchar('"');
	for (; *s; s++) {
		if (*s == '"' || *s == '\\') printf("\\%c", *s);
		else if ((unsigned char)*s < 0x20) printf("\\u%04x", *s);
		else putchar(*s);
	}
	putchar('"');
}

static void dump(struct blob_attr *a, int in_array);

static void dump_list(struct blob_attr *head, size_t len, int is_array)
{
	struct blob_attr *c;
	size_t rem = len;
	int first = 1;

	putchar(is_array ? '[' : '{');
	__blob_for_each_attr(c, head, rem) {
		if (!first) putchar(',');
		first = 0;
		if (!is_array) {
			pjson_str(blobmsg_name(c));
			putchar(':');
		}
		dump(c, is_array);
	}
	putchar(is_array ? ']' : '}');
}

static void dump(struct blob_attr *a, int in_array)
{
	int t = blobmsg_type(a);

	(void)in_array;
	printf("{\"t\":\"%s\",\"v\":", tname(t));
	switch (t) {
	case BLOBMSG_TYPE_ARRAY: dump_list(blobmsg_data(a), blobmsg_data_len(a), 1); break;
	case BLOBMSG_TYPE_TABLE: dump_list(blobmsg_data(a), blobmsg_data_len(a), 0); break;
	case BLOBMSG_TYPE_STRING: pjson_str(blobmsg_get_string(a)); break;
	case BLOBMSG_TYPE_INT64: printf("%" PRId64, (int64_t)blobmsg_get_u64(a)); break;
	case BLOBMSG_TYPE_INT32: printf("%d", (int32_t)blobmsg_get_u32(a)); break;
	case BLOBMSG_TYPE_INT16: printf("%d", (int16_t)blobmsg_get_u16(a)); break;
	case BLOBMSG_TYPE_INT8: printf("%d", blobmsg_get_u8(a)); break;
	default: printf("null");
	}
	putchar('}');
}

static void cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	(void)type;
	*(int *)req->priv = 1;
	if (msg)
		dump_list(blob_data(msg), blob_len(msg), 0);
	putchar('\n');
}

int main(int argc, char **argv)
{
	struct ubus_context *ctx;
	static struct blob_buf b;
	uint32_t id;
	int got = 0, ret;

	if (argc < 3) {
		fprintf(stderr, "usage: %s OBJECT METHOD [key=string ...]\n", argv[0]);
		return 2;
	}
	ctx = ubus_connect(NULL);
	if (!ctx || ubus_lookup_id(ctx, argv[1], &id)) {
		printf("{\"error\":\"not found\"}\n");
		return 1;
	}
	blob_buf_init(&b, 0);
	for (int i = 3; i < argc; i++) {
		char *eq = strchr(argv[i], '=');
		if (eq) {
			*eq = 0;
			blobmsg_add_string(&b, argv[i], eq + 1);
		}
	}
	ret = ubus_invoke(ctx, id, argv[2], b.head, cb, &got, 5000);
	if (ret)
		printf("{\"error\":\"status\",\"status\":%d}\n", ret);
	else if (!got)
		printf("{}\n");
	ubus_free(ctx);
	return ret ? 3 : 0;
}
