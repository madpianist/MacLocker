/*
 * BitLocker unlock on top of libdislocker.
 *
 * Copyright (C) 2026 MacLocker contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "dislocker/dislocker.priv.h"
#include "dislocker/encryption/encommon.h"
#include "dislocker/metadata/datums.h"
#include "dislocker/metadata/vmk.h"
#include "dislocker/return_values.h"

#include "maclocker.h"

/* VMK protection types (BitLocker "key protector" kinds) */
#define PROT_CLEAR_KEY_MIN   0x0000
#define PROT_CLEAR_KEY_MAX   0x00ff
#define PROT_TPM_MIN         0x0100
#define PROT_TPM_MAX         0x01ff
#define PROT_STARTUP_KEY_MIN 0x0200
#define PROT_STARTUP_KEY_MAX 0x02ff
#define PROT_TPM_COMBO_MIN   0x0300
#define PROT_TPM_COMBO_MAX   0x07ff
#define PROT_RECOVERY_MIN    0x0800
#define PROT_RECOVERY_MAX    0x0fff
#define PROT_PASSWORD        0x2000

static const char *cipher_name(uint16_t algo)
{
	switch (algo) {
	case AES_128_DIFFUSER:    return "AES-CBC-128 + Elephant diffuser";
	case AES_256_DIFFUSER:    return "AES-CBC-256 + Elephant diffuser";
	case AES_128_NO_DIFFUSER: return "AES-CBC-128";
	case AES_256_NO_DIFFUSER: return "AES-CBC-256";
	case AES_XTS_128:         return "XTS-AES-128";
	case AES_XTS_256:         return "XTS-AES-256";
	default:                  return "unknown";
	}
}

static const char *state_name(uint16_t state, bool *safe)
{
	*safe = false;
	switch (state) {
	case METADATA_STATE_ENCRYPTED:               *safe = true; return "encrypted";
	case METADATA_STATE_DECRYPTED:               *safe = true; return "decrypted";
	case METADATA_STATE_SWITCHING_ENCRYPTION:    return "converting";
	case METADATA_STATE_SWITCH_ENCRYPTION_PAUSED: return "conversion_paused";
	case METADATA_STATE_EOW_ACTIVATED:           return "encrypt_on_write";
	default:                                     return "unknown";
	}
}

static bool has_protector(dis_metadata_t meta, uint16_t lo, uint16_t hi)
{
	void *datum = NULL;
	return get_vmk_datum_from_range(meta, lo, hi, &datum, NULL) == TRUE;
}

static void map_dis_error(int ret, ml_error *err)
{
	switch (ret) {
	case DIS_RET_ERROR_FILE_OPEN:
	case DIS_RET_ERROR_FILE_READ:
	case DIS_RET_ERROR_FILE_SEEK:
		ml_error_set(err, "io", "Could not read the drive.");
		break;
	case DIS_RET_ERROR_VOLUME_HEADER_READ:
	case DIS_RET_ERROR_VOLUME_HEADER_CHECK:
	case DIS_RET_ERROR_METADATA_OFFSET:
	case DIS_RET_ERROR_METADATA_CHECK:
	case DIS_RET_ERROR_DATASET_CHECK:
		ml_error_set(err, "not_bitlocker",
		             "This partition is not a BitLocker volume, or its BitLocker metadata is damaged.");
		break;
	case DIS_RET_ERROR_METADATA_VERSION_UNSUPPORTED:
	case DIS_RET_ERROR_CRYPTO_ALGORITHM_UNSUPPORTED:
		ml_error_set(err, "unsupported", "This BitLocker version or cipher is not supported.");
		break;
	case DIS_RET_ERROR_VMK_RETRIEVAL:
	case DIS_RET_ERROR_FVEK_RETRIEVAL:
		ml_error_set(err, "wrong_credential", "The password or recovery key is not correct.");
		break;
	case DIS_RET_ERROR_VOLUME_STATE_NOT_SAFE:
		ml_error_set(err, "bitlocker_in_transition",
		             "Windows is still encrypting or decrypting this drive. Let it finish in Windows first.");
		break;
	default:
		ml_error_set(err, "unlock_failed", "Unlocking failed (dislocker error %d).", ret);
	}
}

static dis_context_t new_ctx(const char *volume_path, bool read_only)
{
	dis_context_t ctx = dis_new();
	int t = TRUE;
	DIS_LOGS verbosity = getenv("MACLOCKER_DISLOCKER_DEBUG") ? L_DEBUG : L_CRITICAL;
	if (!ctx)
		return NULL;
	dis_setopt(ctx, DIS_OPT_VOLUME_PATH, volume_path);
	dis_setopt(ctx, DIS_OPT_VERBOSITY, &verbosity);
	if (read_only)
		dis_setopt(ctx, DIS_OPT_READ_ONLY, &t);
	return ctx;
}

int ml_bitlocker_inspect(const char *volume_path, ml_bitlocker_info *info, ml_error *err)
{
	dis_state_e stop = DIS_STATE_AFTER_BITLOCKER_INFORMATION_CHECK;
	dis_context_t ctx = new_ctx(volume_path, true);
	int ret;

	memset(info, 0, sizeof(*info));
	if (!ctx) {
		ml_error_set(err, "internal", "Out of memory");
		return -1;
	}
	dis_setopt(ctx, DIS_OPT_INITIALIZE_STATE, &stop);

	ret = dis_initialize(ctx);
	if (ret < 0) {
		/* dis_initialize() already destroyed the context */
		map_dis_error(ret, err);
		return -1;
	}

	dis_metadata_t meta = ctx->metadata;
	info->is_bitlocker = true;
	info->version = meta->information->version;
	info->encryption = cipher_name(meta->information->dataset.algorithm);
	info->state = state_name(meta->information->curr_state, &info->state_safe);
	if (meta->information->next_state != meta->information->curr_state)
		info->state_safe = false;
	info->volume_size = dis_metadata_encrypted_volume_size(meta);
	info->sector_size = dis_metadata_sector_size(meta);
	info->has_clear_key = has_protector(meta, PROT_CLEAR_KEY_MIN, PROT_CLEAR_KEY_MAX);
	info->has_tpm = has_protector(meta, PROT_TPM_MIN, PROT_TPM_MAX)
	             || has_protector(meta, PROT_TPM_COMBO_MIN, PROT_TPM_COMBO_MAX);
	info->has_startup_key = has_protector(meta, PROT_STARTUP_KEY_MIN, PROT_STARTUP_KEY_MAX);
	info->has_recovery_password = has_protector(meta, PROT_RECOVERY_MIN, PROT_RECOVERY_MAX);
	info->has_password = has_protector(meta, PROT_PASSWORD, PROT_PASSWORD);

	dis_destroy(ctx);
	return 0;
}

/*
 * Accepts a recovery password typed with spaces, dashes or nothing between
 * the eight 6-digit groups and returns the dashed form dislocker expects.
 * Returns false if it is not 48 digits.
 */
static bool normalize_recovery(const char *in, char out[56])
{
	int digits = 0, o = 0;
	for (const char *p = in; *p; p++) {
		if (isdigit((unsigned char)*p)) {
			if (digits == 48)
				return false;
			if (digits > 0 && digits % 6 == 0)
				out[o++] = '-';
			out[o++] = *p;
			digits++;
		} else if (*p != '-' && !isspace((unsigned char)*p)) {
			return false;
		}
	}
	out[o] = '\0';
	return digits == 48;
}

static void wipe_cfg_secrets(dis_context_t ctx)
{
	if (ctx->cfg.user_password) {
		ml_wipe(ctx->cfg.user_password, strlen((char *)ctx->cfg.user_password));
		free(ctx->cfg.user_password);
		ctx->cfg.user_password = NULL;
	}
	if (ctx->cfg.recovery_password) {
		ml_wipe(ctx->cfg.recovery_password, strlen((char *)ctx->cfg.recovery_password));
		free(ctx->cfg.recovery_password);
		ctx->cfg.recovery_password = NULL;
	}
}

dis_context_t ml_unlock(const char *volume_path, const ml_secret *secret,
                        bool read_only, ml_error *err)
{
	dis_context_t ctx = new_ctx(volume_path, read_only);
	char recovery[56];
	int t = TRUE, ret;

	if (!ctx) {
		ml_error_set(err, "internal", "Out of memory");
		return NULL;
	}

	switch (secret ? secret->kind : ML_CRED_NONE) {
	case ML_CRED_NONE:
		dis_setopt(ctx, DIS_OPT_USE_CLEAR_KEY, &t);
		break;
	case ML_CRED_PASSWORD:
		dis_setopt(ctx, DIS_OPT_USE_USER_PASSWORD, &t);
		dis_setopt(ctx, DIS_OPT_SET_USER_PASSWORD, secret->value);
		break;
	case ML_CRED_RECOVERY:
		if (!normalize_recovery(secret->value, recovery)) {
			ml_wipe(recovery, sizeof(recovery));
			dis_destroy(ctx);
			ml_error_set(err, "bad_recovery_format",
			             "A recovery key is 48 digits, in eight groups of six.");
			return NULL;
		}
		dis_setopt(ctx, DIS_OPT_USE_RECOVERY_PASSWORD, &t);
		dis_setopt(ctx, DIS_OPT_SET_RECOVERY_PASSWORD, recovery);
		ml_wipe(recovery, sizeof(recovery));
		break;
	case ML_CRED_BEK_FILE:
		dis_setopt(ctx, DIS_OPT_USE_BEK_FILE, &t);
		dis_setopt(ctx, DIS_OPT_SET_BEK_FILE_PATH, secret->value);
		break;
	}

	ret = dis_initialize(ctx);
	if (ret != DIS_RET_SUCCESS) {
		/* On failure dis_initialize() has already destroyed ctx. */
		if (ret > 0)
			dis_destroy(ctx);
		if (ret == DIS_RET_ERROR_VMK_RETRIEVAL && (!secret || secret->kind == ML_CRED_NONE))
			ml_error_set(err, "credential_required",
			             "This drive is locked. Enter its password or recovery key.");
		else
			map_dis_error(ret, err);
		return NULL;
	}

	wipe_cfg_secrets(ctx);
	return ctx;
}

static void wipe_datum(void *datum)
{
	if (datum)
		ml_wipe(datum, ((datum_header_safe_t *)datum)->datum_size);
}

void ml_lock(dis_context_t ctx)
{
	if (!ctx)
		return;
	wipe_cfg_secrets(ctx);
	wipe_datum(ctx->io_data.vmk);
	wipe_datum(ctx->io_data.fvek);
	/* dis_destroy() frees the keys and wipes the AES contexts (AES_FREE). */
	dis_destroy(ctx);
}
