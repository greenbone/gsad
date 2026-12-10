/* Copyright (C) 2016-2021 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file gsad_gmp_auth.h
 * @brief Authentication GMP
 */

#ifndef _GSAD_GMP_AUTH_H
#define _GSAD_GMP_AUTH_H

#include <glib.h> /* for gchar */
#include <time.h>

int
authenticate_gmp (const gchar *, const gchar *, gchar **, gchar **, gchar **,
                  gchar **, gchar **, time_t *);

int
logout_gmp (const gchar *username, const gchar *password);

int
refresh_tokens_gmp (const gchar *, const gchar *, gboolean, gchar **, gchar **,
                    time_t *);

int
logout_tokens_gmp (const gchar *, const gchar *);

#endif /* _GSAD_GMP_AUTH_H */
