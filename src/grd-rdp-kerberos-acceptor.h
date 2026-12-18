/*
 * Copyright (C) 2026 The GNOME Remote Desktop contributors
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA
 * 02111-1307, USA.
 */

#pragma once

#include <gio/gio.h>

#define GRD_TYPE_RDP_KERBEROS_ACCEPTOR (grd_rdp_kerberos_acceptor_get_type ())
G_DECLARE_FINAL_TYPE (GrdRdpKerberosAcceptor, grd_rdp_kerberos_acceptor,
                      GRD, RDP_KERBEROS_ACCEPTOR, GObject)

GrdRdpKerberosAcceptor *grd_rdp_kerberos_acceptor_new (const char *keytab,
                                                       const char *username);

const char *grd_rdp_kerberos_acceptor_get_username (GrdRdpKerberosAcceptor *acceptor);

gboolean grd_rdp_kerberos_acceptor_accept (GrdRdpKerberosAcceptor  *acceptor,
                                           GVariant                *token,
                                           GVariant               **reply,
                                           gboolean                *complete,
                                           GVariant               **security_context,
                                           GError                 **error);
