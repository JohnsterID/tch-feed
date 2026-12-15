// SPDX-License-Identifier: GPL-2.0-only
/*
 * "ghash" shash for Linux 4.1 on 32-bit ARM, backed by the scalar "4-bit" GHASH
 * routines of OpenSSL's ghash-armv4 (Andy Polyakov; NEON code compiled out).
 * Written for tch-feed; the interface and the streaming semantics follow the
 * 4.1 kernel's crypto/ghash-generic.c, which it outranks (priority 150 against
 * 100) when loaded.
 *
 * The per-key table is 256 bytes (16 x 128 bit) instead of ghash-generic's 4 KiB
 * gf128mul_4k table; it lives in the tfm context, so setkey never allocates.
 */
#include <crypto/algapi.h>
#include <crypto/internal/hash.h>
#include <linux/crypto.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ghash-4bit-table.h"

#define GHASH_DRIVER		"ghash-arm"
#define GHASH_BLOCK_SIZE	16
#define GHASH_DIGEST_SIZE	16

struct ghash_arm_ctx {
	struct ghash4_entry table[16];
	bool keyed;
};

static int ghash_arm_init(struct shash_desc *desc)
{
	memset(shash_desc_ctx(desc), 0, sizeof(struct ghash4_desc));
	return 0;
}

static int ghash_arm_setkey(struct crypto_shash *tfm, const u8 *key,
			    unsigned int keylen)
{
	struct ghash_arm_ctx *ctx = crypto_shash_ctx(tfm);

	if (keylen != GHASH_BLOCK_SIZE) {
		crypto_shash_set_flags(tfm, CRYPTO_TFM_RES_BAD_KEY_LEN);
		return -EINVAL;
	}
	ghash4_init_table(ctx->table, key);
	ctx->keyed = true;
	return 0;
}

static int ghash_arm_update(struct shash_desc *desc, const u8 *src,
			    unsigned int srclen)
{
	struct ghash_arm_ctx *ctx = crypto_shash_ctx(desc->tfm);

	if (!ctx->keyed)
		return -ENOKEY;
	ghash4_update(shash_desc_ctx(desc), ctx->table, src, srclen);
	return 0;
}

static int ghash_arm_final(struct shash_desc *desc, u8 *dst)
{
	struct ghash_arm_ctx *ctx = crypto_shash_ctx(desc->tfm);
	struct ghash4_desc *d = shash_desc_ctx(desc);

	if (!ctx->keyed)
		return -ENOKEY;
	ghash4_flush(d, ctx->table);
	memcpy(dst, d->buffer, GHASH_DIGEST_SIZE);
	return 0;
}

static void ghash_arm_exit_tfm(struct crypto_tfm *tfm)
{
	struct ghash_arm_ctx *ctx = crypto_tfm_ctx(tfm);

	memzero_explicit(ctx, sizeof(*ctx));
}

static struct shash_alg ghash_arm_alg = {
	.digestsize	= GHASH_DIGEST_SIZE,
	.init		= ghash_arm_init,
	.update		= ghash_arm_update,
	.final		= ghash_arm_final,
	.setkey		= ghash_arm_setkey,
	.descsize	= sizeof(struct ghash4_desc),
	.base		= {
		.cra_name		= "ghash",
		.cra_driver_name	= GHASH_DRIVER,
		.cra_priority		= 150,
		.cra_flags		= CRYPTO_ALG_TYPE_SHASH,
		.cra_blocksize		= GHASH_BLOCK_SIZE,
		.cra_ctxsize		= sizeof(struct ghash_arm_ctx),
		.cra_alignmask		= 0,
		.cra_module		= THIS_MODULE,
		.cra_exit		= ghash_arm_exit_tfm,
	},
};

static int __init ghash_arm_mod_init(void)
{
	return crypto_register_shash(&ghash_arm_alg);
}

static void __exit ghash_arm_mod_exit(void)
{
	crypto_unregister_shash(&ghash_arm_alg);
}

module_init(ghash_arm_mod_init);
module_exit(ghash_arm_mod_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("GHASH, 4-bit tables (" GHASH_DRIVER ")");
MODULE_ALIAS_CRYPTO("ghash");
MODULE_ALIAS_CRYPTO(GHASH_DRIVER);
