/* SPDX-License-Identifier: GPL-2.0 */
/*
 * wl_ioctl_core.h - portable Broadcom wl-ioctl ABI handler for kmod-wl-sta.
 *
 * The -Dwl wpa_supplicant backend (patches/wpa_supplicant/driver_wl.c) drives a
 * STA through SIOCDEVPRIVATE+0 (0x89f0) carrying a 24-byte wl_ioctl_t header
 * {u32 cmd; ptr buf; u32 len; u8 set; u32 used; u32 needed} (confirmed against
 * The stock wl.ko's wl_ioctl entry at 0x1736cc: copy_from_user of 24 bytes
 * then the buf payload). This module presents the SUBSET of that ABI the
 * backend actually issues, on the wlsta0 netdev the glue creates. The
 * marshalling (parse requests, build the wl_bss_info_t v109 reply with the
 * exact offsets driver_wl.c reads) is isolated here as plain C so it links into
 * both the kernel glue (after copy_from_user) and the offline unit test.
 * Stateful actions (start the join, disassoc,
 * install a key) are delegated to callbacks the glue/test provides.
 *
 * No kernel/libc dependency beyond memcpy/memcmp/memset. The byte offsets and
 * the magic (0x14e46c77) mirror driver_wl.c exactly; see that file for the ABI
 * notes.
 */
#ifndef WL_STA_WL_IOCTL_CORE_H
#define WL_STA_WL_IOCTL_CORE_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t  s32;
#endif

#define WL_IOCTL_MAGIC		0x14e46c77u

/* the subset of WLC_* commands the backend issues (driver_wl.c) */
#define WL_IOC_GET_MAGIC	0
#define WL_IOC_SET_INFRA	20
#define WL_IOC_SET_AUTH		22
#define WL_IOC_GET_BSSID	23
#define WL_IOC_GET_SSID		25
#define WL_IOC_SET_SSID		26
#define WL_IOC_GET_CHANNEL	29
#define WL_IOC_DISASSOC		52
#define WL_IOC_SCB_AUTHORIZE	121
#define WL_IOC_SCB_DEAUTHORIZE	122
#define WL_IOC_SET_WSEC		134
#define WL_IOC_GET_BSS_INFO	136
#define WL_IOC_SET_WPA_AUTH	165
#define WL_IOC_GET_VAR		262
#define WL_IOC_SET_VAR		263
#define WL_IOC_SAE_AUTH_FRAME	325	/* host SAE auth frame (raw 802.11) */

#define WL_IOC_CCMP_ALGO	4	/* CRYPTO_ALGO_AES_CCM */
#define WL_IOC_BIP_ALGO		13	/* CRYPTO_ALGO_BIP (driver_wl.c bip_algo default) */
#define WL_IOC_EVMASK_MAX	32	/* event_msgs_ext mask bytes (events 0-255) */
#define WL_IOC_SCB_ASSOC_LEN	52	/* "scb_assoc": ssid_len, ssid[32], bssid, pad */
#define WL_IOC_AF_HDR		28	/* "actframe": wl_af_params up to data[] */
#define WL_IOC_AF_MAX		1800	/* ACTION_FRAME_SIZE */
#define WL_IOC_ASSOC_INFO_LEN	28	/* wl_assoc_info_t: req_len, resp_len, flags,
					 * req capab/listen, reassoc bssid,
					 * resp capab/status/aid */

struct wl_sta_dev {
	/* current association state, filled by the glue/test from FSM events */
	u8  cur_bssid[6];
	u8  cur_ssid[32];
	u8  cur_ssid_len;
	int channel;			/* 1..14, 0 = unknown */
	int associated;			/* GET_BSSID succeeds once set */
	int authorized;			/* SCB_AUTHORIZE seen */

	/* the AP's RSN/beacon IEs to report in GET_BSS_INFO (from the sim AP) */
	u8  ies[256];
	u16 ie_len;

	/* accepted configuration (inspectable; set by SET_INFRA/AUTH/WSEC/...) */
	u32 infra, auth_type, wsec, wpa_auth;

	/* the iovars the SAE path writes, recorded */
	u32 auth_alg;			/* "auth" iovar: 0 open, 3 SAE */
	u32 mfp;			/* "mfp" iovar: 0, 1 capable, 2 required */
	u8  wpaie[256];			/* "wpaie": the STA's own RSN IE
					 * (plus e.g. the OWE DH element) */
	u16 wpaie_len;
	/* the last (re)association, for the "assoc_info",
	 * "assoc_req_ies" and "assoc_resp_ies" GET iovars (broadcom-sta's
	 * wl_get_assoc_ies): the IEs after the fixed fields of each frame,
	 * filled by the glue/test when the association succeeds or is refused */
	u8  assoc_req_ies[256];
	u16 assoc_req_len;
	u8  assoc_resp_ies[256];
	u16 assoc_resp_len;
	u16 assoc_resp_status, assoc_resp_aid;
	/* event_msgs_ext mask (bit n = event n; the stock dhd enables 0-191) */
	u8  evmask[WL_IOC_EVMASK_MAX];

	/* callbacks for stateful actions (any may be NULL) */
	void *ctx;
	int (*start_join)(void *ctx, const u8 *ssid, u8 ssid_len,
			  const u8 *bssid /* 6 bytes, all-zero = any */);
	int (*disassoc)(void *ctx);
	int (*key_install)(void *ctx, u32 index, int pairwise, u32 algo,
			   const u8 *key, u32 key_len, const u8 *ea /* 6 */);
	int (*set_iovar)(void *ctx, const char *name, const u8 *val, u32 len);
	/* (any may be NULL): ioctl 325 (an SAE Authentication frame
	 * from the supplicant), the "scb_assoc" iovar (SAE done: associate),
	 * and a BIP IGTK from "wsec_key" (algo 13, index 4/5) with its IPN
	 * (6 bytes LE, zero unless iv_initialized). */
	int (*sae_frame)(void *ctx, const u8 *frame, u32 len);
	int (*scb_assoc)(void *ctx, const u8 *ssid, u8 ssid_len, const u8 *bssid);
	int (*igtk_install)(void *ctx, u32 index, const u8 *key, u32 key_len,
			    const u8 *ipn6);
	/* (may be NULL): the "actframe" iovar, an Action frame for
	 * `da` (6 bytes); body = category onwards, len bytes */
	int (*action_tx)(void *ctx, const u8 *da, const u8 *body, u32 len);
	/* (appended): the RSC of the key a "wsec_key" iovar installs,
	 * PN0..PN5 little-endian (rxiv.lo, rxiv.hi), set while key_install
	 * runs; key_rsc_set = 0 unless the iovar has iv_initialized. */
	u8  key_rsc[6];
	u8  key_rsc_set;
};

/* Is event `ev` enabled in the event_msgs_ext mask? */
int wl_sta_dev_event_enabled(const struct wl_sta_dev *d, u32 ev);

void wl_sta_dev_init(struct wl_sta_dev *d);

/*
 * Handle one wl ioctl. in/in_len is the user buffer (already copied in);
 * out/out_cap is the reply buffer (the glue copies *used bytes back to user).
 * Returns 0 on success, negative on error (the glue maps it to the ioctl rc).
 * *used = bytes written to out; *needed = bytes a larger buffer would need.
 */
int wl_sta_ioctl(struct wl_sta_dev *d, u32 cmd, int set,
		 const u8 *in, u32 in_len, u8 *out, u32 out_cap,
		 u32 *used, u32 *needed);

/*
 * The glue's marshalling step, factored out so the exact bounds the
 * kernel uses are fuzzable offline. wl_ioctl_t is the 24-byte native-endian
 * struct the backend passes (u32 cmd @0; 32-bit user ptr @4; u32 len @8;
 * u8 set @12; u32 used @16; u32 needed @20). in_len is the number of payload
 * bytes the glue may copy in: min(len, in_cap), 0 when buf is NULL.
 */
struct wl_ioc_req {
	u32 cmd;
	u32 buf;		/* user pointer value (32-bit ARM ABI) */
	u32 len;		/* user buffer length as given */
	int set;
	u32 in_len;		/* clamped copy-in length */
};
void wl_sta_ioctl_parse_hdr(const u8 raw[24], u32 in_cap, struct wl_ioc_req *r);
/* bytes to copy back to the user buffer: min(used, user len, out_cap) */
u32 wl_sta_ioctl_copyout_len(u32 used, u32 user_len, u32 out_cap);

/* Build the wl_bss_info v109 reply (exposed for the test). Returns total length
 * written (including the leading u32 length word driver_wl.c skips), 0 on a
 * short buffer. */
u32 wl_sta_build_bss_info(const struct wl_sta_dev *d, u8 *out, u32 out_cap);

#endif /* WL_STA_WL_IOCTL_CORE_H */
