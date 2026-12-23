"""Role-based access control for the control socket.

The daemon identifies every client by the kernel-verified peer credentials of the Unix
socket (``SO_PEERCRED``); nothing the client sends can change who it is.

=========  ==========================================================  ===========================
Role       Who                                                         Can
=========  ==========================================================  ===========================
root       uid 0 (i.e. ``sudo port-authority ...``)                     everything
admin      members of ``auth.admin_group`` (port-authority-admin)       change lists, mode, reload
viewer     members of ``auth.viewer_group`` (port-authority)            status, lists, events
(none)     everyone else                                                nothing
=========  ==========================================================  ===========================

* ``auth.require_sudo_for_admin = true`` demotes admin-group members to viewer, so every
  change requires ``sudo`` (and therefore shows up in sudo's own logs).
* Commands in ``auth.root_only_commands`` (by default: setting/deleting API keys and tearing
  down the firewall) always require uid 0.
"""
from __future__ import annotations

import grp
import os
import pwd
import socket
import struct
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

ROLE_ADMIN = "admin"
ROLE_VIEWER = "viewer"
_RANK = {None: 0, ROLE_VIEWER: 1, ROLE_ADMIN: 2}


@dataclass(frozen=True)
class Identity:
    uid: int
    user: str
    role: Optional[str]
    is_root: bool
    pid: int = 0
    groups: Tuple[str, ...] = ()


def peer_credentials(sock: socket.socket) -> Tuple[int, int, int]:
    """Return (pid, uid, gid) of the process on the other end of a Unix socket."""
    fmt = "3i"
    data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize(fmt))
    return struct.unpack(fmt, data)


def _default_groups_for(uid: int, gid: int) -> Tuple[str, List[str]]:
    try:
        pw = pwd.getpwuid(uid)
    except KeyError:
        return str(uid), []
    names = []
    for g in os.getgrouplist(pw.pw_name, gid):
        try:
            names.append(grp.getgrgid(g).gr_name)
        except KeyError:
            continue
    return pw.pw_name, names


GroupLookup = Callable[[int, int], Tuple[str, List[str]]]


class Authorizer:
    def __init__(self, auth_cfg, group_lookup: Optional[GroupLookup] = None) -> None:
        self.cfg = auth_cfg
        self.group_lookup = group_lookup or _default_groups_for

    def identify(self, uid: int, gid: int, pid: int = 0) -> Identity:
        user, groups = self.group_lookup(uid, gid)
        if uid == 0:
            return Identity(uid, user or "root", ROLE_ADMIN, True, pid, tuple(groups))
        role: Optional[str] = None
        if self.cfg.admin_group in groups:
            role = ROLE_VIEWER if self.cfg.require_sudo_for_admin else ROLE_ADMIN
        elif self.cfg.viewer_group in groups:
            role = ROLE_VIEWER
        return Identity(uid, user, role, False, pid, tuple(groups))

    def check(self, identity: Identity, command: str, required_role: str) -> Optional[str]:
        """Return None if allowed, else a human-readable reason."""
        if identity.role is None:
            return (f"user '{identity.user}' is not authorized; ask an administrator to add you to the "
                    f"'{self.cfg.viewer_group}' (read-only) or '{self.cfg.admin_group}' group, or use sudo")
        if command in self.cfg.root_only_commands and not identity.is_root:
            return f"'{command}' requires root: run it with sudo"
        if _RANK[identity.role] < _RANK[required_role]:
            if self.cfg.require_sudo_for_admin and self.cfg.admin_group in identity.groups:
                return f"'{command}' requires sudo (auth.require_sudo_for_admin = true)"
            return (f"'{command}' requires the admin role: use sudo or join the '{self.cfg.admin_group}' group")
        return None
