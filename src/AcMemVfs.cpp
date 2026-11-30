/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "AcMemVfsTree.hpp"

#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <mach/memory_object_types.h>
#include <sys/dirent.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/kauth.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/ubc.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/vnode.h>
#include <sys/vnode_if.h>
#include <sys/xattr.h>

extern "C" {

// Exported by XNU; invoked right after vfs_mountroot() and before /sbin/launchd.
extern void (*mountroot_post_hook) (void);

// Exported by XNU; filesystem allowlist relaxed by Kernel.Quirks.AllowKernelVfsMount.
extern int vfs_mount_at_path (const char *fstype, const char *path, vnode_t devvp, vnode_t vp, void *data,
                              size_t datalen, int flags, int kflags);

// Standard BSD KPI for copying between kernel buffers and struct uio.
extern int uiomove (const char *cp, int n, struct uio *uio);

extern kern_return_t AcMemVfsKmodStart (kmod_info_t *ki, void *data);
extern kern_return_t AcMemVfsKmodStop (kmod_info_t *ki, void *data);

} // extern "C"

namespace {

static constexpr char     kFsName[]           = "acvfs";
static constexpr uint32_t kBlockSize          = 4096u;
static constexpr uint32_t kMaxRetainedBlobs   = acmemvfs::kMaxNodes;
static constexpr time_t   kFallbackTimestampS = 1735689600; // 2025-01-01T00:00:00Z
static constexpr int      kKernelMountNoAuth  = 1;          // KERNEL_MOUNT_NOAUTH
static constexpr uint32_t kMaxMountRetries    = 25u;
static constexpr uint32_t kFallbackDelayTicks = 25u; // 25 * 20 ms = 500 ms

static IOLock    *gStateLock                = nullptr;
static vfstable_t gVfsTable                 = nullptr;
static int (**gVnodeOpVector) (void *)      = nullptr;
static void (*gPrevMountRootHook) (void)    = nullptr;
static bool                gVfsRegistered   = false;
static bool                gRootMounted     = false;
static bool                gHookFired       = false;
static bool                gTreesReady      = false;
static bool                gMountInProgress = false;
static int32_t             gVfsAddErr       = 0;
static uint32_t            gHookCallCount   = 0u;
static uint32_t            gPollTickCount   = 0u;
static uint32_t            gRootSeenTicks   = 0u;
static uint32_t            gMountCount      = 0u;
static acmemvfs::MountTree gMounts[acmemvfs::kMaxMounts];
static OSData             *gRetainedBlobs[kMaxRetainedBlobs];
static uint32_t            gRetainedBlobCount = 0u;
static struct timespec     gMountTime         = {kFallbackTimestampS, 0};

// ---------------------------------------------------------------------------
// Vnode creation and lifecycle
// ---------------------------------------------------------------------------

static int
AcVfsGetOrCreateVnode (mount_t mp, vnode_t dvp, struct componentname *cnp, acmemvfs::Node *node, vnode_t *vpp)
{
  if ((mp == nullptr) || (node == nullptr) || (vpp == nullptr)) {
    return EINVAL;
  }

  for (;;) {
    IOLockLock (gStateLock);
    if (node->vp != nullptr) {
      vnode_t  vp  = reinterpret_cast<vnode_t> (node->vp);
      uint32_t vid = node->vid;
      IOLockUnlock (gStateLock);
      if (vnode_getwithvid (vp, vid) == 0) {
        *vpp = vp;
        return 0;
      }
      continue;
    }

    if (node->allocating) {
      IOLockSleep (gStateLock, node, THREAD_UNINT);
      IOLockUnlock (gStateLock);
      continue;
    }

    node->allocating = true;
    IOLockUnlock (gStateLock);

    struct vnode_fsparam param;
    bzero (&param, sizeof (param));
    param.vnfs_mp         = mp;
    param.vnfs_vtype      = node->isDir ? VDIR : VREG;
    param.vnfs_str        = kFsName;
    param.vnfs_dvp        = (node->ino == acmemvfs::kRootIno) ? nullptr : dvp;
    param.vnfs_fsnode     = node;
    param.vnfs_vops       = gVnodeOpVector;
    param.vnfs_markroot   = (node->ino == acmemvfs::kRootIno) ? 1 : 0;
    param.vnfs_marksystem = 0;
    param.vnfs_rdev       = 0;
    param.vnfs_filesize   = node->isDir ? 0 : (off_t)node->size;
    param.vnfs_cnp        = cnp;
    param.vnfs_flags      = VNFS_ADDFSREF;

    vnode_t vp  = nullptr;
    int     err = vnode_create (VNCREATE_FLAVOR, (uint32_t)sizeof (param), &param, &vp);

    IOLockLock (gStateLock);
    if (err == 0) {
      node->vp  = vp;
      node->vid = vnode_vid (vp);
    }
    node->allocating = false;
    IOLockWakeup (gStateLock, node, false);
    IOLockUnlock (gStateLock);

    if (err != 0) {
      return err;
    }

    *vpp = vp;
    return 0;
  }
}

// ---------------------------------------------------------------------------
// Vnode operations (vnops)
// ---------------------------------------------------------------------------

static int
AcVfsVnopDefault (void *apRaw)
{
  (void)apRaw;
  return ENOTSUP;
}

static int
AcVfsVnopLookup (void *apRaw)
{
  struct vnop_lookup_args *ap  = reinterpret_cast<struct vnop_lookup_args *> (apRaw);
  vnode_t                  dvp = ap->a_dvp;
  struct componentname    *cnp = ap->a_cnp;
  *ap->a_vpp                   = nullptr;

  if ((dvp == nullptr) || (cnp == nullptr)) {
    return EINVAL;
  }

  acmemvfs::Node *dir = reinterpret_cast<acmemvfs::Node *> (vnode_fsnode (dvp));
  if ((dir == nullptr) || !dir->isDir) {
    return ENOTDIR;
  }

  mount_t     mp      = vnode_mount (dvp);
  const char *name    = cnp->cn_nameptr;
  size_t      nameLen = (size_t)cnp->cn_namelen;

  if ((cnp->cn_flags & ISDOTDOT) != 0) {
    acmemvfs::Node *parent = (dir->parent != nullptr) ? dir->parent : dir;
    return AcVfsGetOrCreateVnode (mp, nullptr, nullptr, parent, ap->a_vpp);
  }

  if ((nameLen == 1u) && (name[0] == '.')) {
    int err = vnode_get (dvp);
    if (err == 0) {
      *ap->a_vpp = dvp;
    }
    return err;
  }

  acmemvfs::MountTree *tree = reinterpret_cast<acmemvfs::MountTree *> (vfs_fsprivate (mp));
  if (tree == nullptr) {
    return ENOENT;
  }

  acmemvfs::Node *child = tree->findChild (dir, name, nameLen);
  if (child == nullptr) {
    if ((cnp->cn_nameiop == CREATE) || (cnp->cn_nameiop == RENAME)) {
      return EROFS;
    }
    // Returning ENOENT allows XNU MNT_UNION lookup() to fall through to the underlying SSV directory.
    return ENOENT;
  }

  return AcVfsGetOrCreateVnode (mp, dvp, cnp, child, ap->a_vpp);
}

static int
AcVfsVnopOpen (void *apRaw)
{
  struct vnop_open_args *ap = reinterpret_cast<struct vnop_open_args *> (apRaw);
  if ((ap->a_mode & (FWRITE | O_APPEND | O_TRUNC)) != 0) {
    return EROFS;
  }
  return 0;
}

static int
AcVfsVnopClose (void *apRaw)
{
  (void)apRaw;
  return 0;
}

static int
AcVfsVnopAccess (void *apRaw)
{
  struct vnop_access_args        *ap            = reinterpret_cast<struct vnop_access_args *> (apRaw);
  static constexpr kauth_action_t kWriteActions = KAUTH_VNODE_WRITE_DATA | KAUTH_VNODE_APPEND_DATA |
                                                  KAUTH_VNODE_DELETE | KAUTH_VNODE_DELETE_CHILD |
                                                  KAUTH_VNODE_WRITE_ATTRIBUTES | KAUTH_VNODE_WRITE_EXTATTRIBUTES |
                                                  KAUTH_VNODE_WRITE_SECURITY | KAUTH_VNODE_TAKE_OWNERSHIP;

  if ((ap->a_action & kWriteActions) != 0) {
    return EROFS;
  }
  return 0;
}

static int
AcVfsVnopGetattr (void *apRaw)
{
  struct vnop_getattr_args *ap  = reinterpret_cast<struct vnop_getattr_args *> (apRaw);
  vnode_t                   vp  = ap->a_vp;
  struct vnode_attr        *vap = ap->a_vap;
  acmemvfs::Node           *n   = reinterpret_cast<acmemvfs::Node *> (vnode_fsnode (vp));
  mount_t                   mp  = vnode_mount (vp);

  if ((n == nullptr) || (vap == nullptr) || (mp == nullptr)) {
    return EINVAL;
  }

  uint64_t logicalSize = n->isDir ? ((uint64_t)(2u + n->childCount) * 64ULL) : n->size;
  uint64_t allocSize   = (logicalSize + (kBlockSize - 1u)) & ~((uint64_t)kBlockSize - 1ULL);
  uint32_t nlink       = n->isDir ? (2u + n->subdirCount) : 1u;

  VATTR_RETURN (vap, va_type, n->isDir ? VDIR : VREG);
  VATTR_RETURN (vap, va_mode, (mode_t)(n->mode & 07777u));
  VATTR_RETURN (vap, va_nlink, nlink);
  VATTR_RETURN (vap, va_uid, 0u);
  VATTR_RETURN (vap, va_gid, 0u);
  VATTR_RETURN (vap, va_fsid, (uint32_t)vfs_statfs (mp)->f_fsid.val[0]);
  VATTR_RETURN (vap, va_fileid, n->ino);
  VATTR_RETURN (vap, va_parentid, (n->parent != nullptr) ? n->parent->ino : n->ino);
  VATTR_RETURN (vap, va_linkid, n->ino);
  VATTR_RETURN (vap, va_data_size, logicalSize);
  VATTR_RETURN (vap, va_total_size, logicalSize);
  VATTR_RETURN (vap, va_data_alloc, allocSize);
  VATTR_RETURN (vap, va_total_alloc, allocSize);
  VATTR_RETURN (vap, va_iosize, kBlockSize);
  VATTR_RETURN (vap, va_flags, 0u);
  VATTR_RETURN (vap, va_gen, 1u);
  VATTR_RETURN (vap, va_rdev, 0);
  VATTR_RETURN (vap, va_access_time, gMountTime);
  VATTR_RETURN (vap, va_modify_time, gMountTime);
  VATTR_RETURN (vap, va_change_time, gMountTime);
  VATTR_RETURN (vap, va_create_time, gMountTime);
  VATTR_RETURN (vap, va_filerev, 1ULL);
  VATTR_RETURN (vap, va_encoding, 0u);

  return 0;
}

static int
AcVfsVnopRead (void *apRaw)
{
  struct vnop_read_args *ap = reinterpret_cast<struct vnop_read_args *> (apRaw);
  acmemvfs::Node        *n  = reinterpret_cast<acmemvfs::Node *> (vnode_fsnode (ap->a_vp));
  if (n == nullptr) {
    return EIO;
  }
  if (n->isDir) {
    return EISDIR;
  }

  struct uio *uio = ap->a_uio;
  off_t       off = uio_offset (uio);
  if (off < 0) {
    return EINVAL;
  }
  if ((uint64_t)off >= n->size) {
    return 0;
  }

  user_ssize_t resid = uio_resid (uio);
  if (resid <= 0) {
    return 0;
  }

  uint64_t avail  = n->size - (uint64_t)off;
  uint64_t toCopy = ((uint64_t)resid < avail) ? (uint64_t)resid : avail;
  while (toCopy > 0ULL) {
    int chunk = (toCopy > 0x100000ULL) ? 0x100000 : (int)toCopy;
    int err   = uiomove (reinterpret_cast<const char *> (n->data + (uint64_t)off), chunk, uio);
    if (err != 0) {
      return err;
    }
    off += chunk;
    toCopy -= (uint64_t)chunk;
  }

  return 0;
}

static int
AcVfsVnopPagein (void *apRaw)
{
  struct vnop_pagein_args *ap      = reinterpret_cast<struct vnop_pagein_args *> (apRaw);
  acmemvfs::Node          *n       = reinterpret_cast<acmemvfs::Node *> (vnode_fsnode (ap->a_vp));
  bool                     commit  = (ap->a_flags & UPL_NOCOMMIT) == 0;
  upl_t                    pl      = ap->a_pl;
  upl_offset_t             plOff   = ap->a_pl_offset;
  off_t                    fOff    = ap->a_f_offset;
  size_t                   reqSize = ap->a_size;

  if ((n == nullptr) || n->isDir || (pl == nullptr) || (fOff < 0)) {
    if (commit && (pl != nullptr)) {
      ubc_upl_abort_range (pl, plOff, (upl_size_t)reqSize, UPL_ABORT_FREE_ON_EMPTY | UPL_ABORT_ERROR);
    }
    return EINVAL;
  }

  if (reqSize == 0u) {
    if (commit) {
      ubc_upl_commit_range (pl, plOff, 0u, UPL_COMMIT_FREE_ON_EMPTY);
    }
    return 0;
  }

  vm_offset_t kva = 0;
  int         err = ubc_upl_map (pl, &kva);
  if (err != 0) {
    if (commit) {
      ubc_upl_abort_range (pl, plOff, (upl_size_t)reqSize, UPL_ABORT_FREE_ON_EMPTY | UPL_ABORT_ERROR);
    }
    return EIO;
  }

  uint8_t *dst    = reinterpret_cast<uint8_t *> (kva) + plOff;
  uint64_t copied = 0ULL;
  if ((uint64_t)fOff < n->size) {
    uint64_t avail = n->size - (uint64_t)fOff;
    copied         = (reqSize < avail) ? (uint64_t)reqSize : avail;
    if ((copied > 0ULL) && (n->data != nullptr)) {
      memcpy (dst, n->data + (uint64_t)fOff, (size_t)copied);
    }
  }
  if (copied < (uint64_t)reqSize) {
    bzero (dst + copied, reqSize - (size_t)copied);
  }

  ubc_upl_unmap (pl);

  if (commit) {
    ubc_upl_commit_range (pl, plOff, (upl_size_t)reqSize, UPL_COMMIT_FREE_ON_EMPTY);
  }
  return 0;
}

static int
AcVfsVnopMmap (void *apRaw)
{
  (void)apRaw;
  return 0;
}

static int
AcVfsVnopMnomap (void *apRaw)
{
  (void)apRaw;
  return 0;
}

static int
AcVfsEmitDirent (struct uio *uio, bool extended, uint64_t ino, uint8_t dType, const char *name, size_t nameLen,
                 uint64_t nextCookie)
{
  if (extended) {
    struct direntry de;
    bzero (&de, sizeof (de));
    uint16_t recLen = (uint16_t)((offsetof (struct direntry, d_name) + nameLen + 1u + 7u) & ~7u);
    if ((uint64_t)uio_resid (uio) < recLen) {
      return EOVERFLOW;
    }
    de.d_ino     = ino;
    de.d_seekoff = nextCookie;
    de.d_reclen  = recLen;
    de.d_namlen  = (uint16_t)nameLen;
    de.d_type    = dType;
    memcpy (de.d_name, name, nameLen);
    de.d_name[nameLen] = '\0';
    return uiomove (reinterpret_cast<const char *> (&de), recLen, uio);
  }

  struct dirent d;
  bzero (&d, sizeof (d));
  uint16_t recLen = (uint16_t)((offsetof (struct dirent, d_name) + nameLen + 1u + 3u) & ~3u);
  if ((uint64_t)uio_resid (uio) < recLen) {
    return EOVERFLOW;
  }
  d.d_fileno = (ino_t)ino;
  d.d_reclen = recLen;
  d.d_type   = dType;
  d.d_namlen = (uint8_t)nameLen;
  memcpy (d.d_name, name, nameLen);
  d.d_name[nameLen] = '\0';
  return uiomove (reinterpret_cast<const char *> (&d), recLen, uio);
}

static int
AcVfsVnopReaddir (void *apRaw)
{
  struct vnop_readdir_args *ap  = reinterpret_cast<struct vnop_readdir_args *> (apRaw);
  acmemvfs::Node           *dir = reinterpret_cast<acmemvfs::Node *> (vnode_fsnode (ap->a_vp));
  if ((dir == nullptr) || !dir->isDir) {
    return ENOTDIR;
  }

  struct uio *uio      = ap->a_uio;
  bool        extended = (ap->a_flags & VNODE_READDIR_EXTENDED) != 0;
  off_t       cookie   = uio_offset (uio);
  if (cookie < 0) {
    return EINVAL;
  }

  int      emitted = 0;
  uint64_t idx     = (uint64_t)cookie;
  uint64_t total   = 2ULL + (uint64_t)dir->childCount;
  int      err     = 0;

  while (idx < total) {
    uint64_t    ino     = 0ULL;
    uint8_t     dType   = DT_UNKNOWN;
    const char *name    = nullptr;
    size_t      nameLen = 0u;

    if (idx == 0ULL) {
      ino     = dir->ino;
      dType   = DT_DIR;
      name    = ".";
      nameLen = 1u;
    } else if (idx == 1ULL) {
      ino     = (dir->parent != nullptr) ? dir->parent->ino : dir->ino;
      dType   = DT_DIR;
      name    = "..";
      nameLen = 2u;
    } else {
      uint64_t        childIdx = idx - 2ULL;
      acmemvfs::Node *child    = dir->firstChild;
      while ((child != nullptr) && (childIdx > 0ULL)) {
        child = child->nextSibling;
        childIdx--;
      }
      if (child == nullptr) {
        break;
      }
      ino     = child->ino;
      dType   = child->isDir ? DT_DIR : DT_REG;
      name    = child->name;
      nameLen = child->nameLen;
    }

    err = AcVfsEmitDirent (uio, extended, ino, dType, name, nameLen, idx + 1ULL);
    if (err == EOVERFLOW) {
      err = 0;
      break;
    }
    if (err != 0) {
      break;
    }
    idx++;
    emitted++;
  }

  uio_setoffset (uio, (off_t)idx);
  if (ap->a_numdirent != nullptr) {
    *ap->a_numdirent = emitted;
  }
  if (ap->a_eofflag != nullptr) {
    *ap->a_eofflag = (idx >= total) ? 1 : 0;
  }
  return err;
}

static int
AcVfsVnopPathconf (void *apRaw)
{
  struct vnop_pathconf_args *ap = reinterpret_cast<struct vnop_pathconf_args *> (apRaw);
  switch (ap->a_name) {
    case _PC_LINK_MAX:
      *ap->a_retval = 32767;
      return 0;
    case _PC_NAME_MAX:
      *ap->a_retval = (int)(acmemvfs::kMaxNameLen - 1u);
      return 0;
    case _PC_PATH_MAX:
      *ap->a_retval = 1024;
      return 0;
    case _PC_CHOWN_RESTRICTED:
      *ap->a_retval = 200112;
      return 0;
    case _PC_NO_TRUNC:
      *ap->a_retval = 200112;
      return 0;
    case _PC_CASE_SENSITIVE:
      *ap->a_retval = 1;
      return 0;
    case _PC_CASE_PRESERVING:
      *ap->a_retval = 1;
      return 0;
    default:
      return EINVAL;
  }
}

static int
AcVfsVnopGetxattr (void *apRaw)
{
  (void)apRaw;
  return ENOATTR;
}

static int
AcVfsVnopListxattr (void *apRaw)
{
  struct vnop_listxattr_args *ap = reinterpret_cast<struct vnop_listxattr_args *> (apRaw);
  if (ap->a_size != nullptr) {
    *ap->a_size = 0;
  }
  return 0;
}

static int
AcVfsVnopFsync (void *apRaw)
{
  (void)apRaw;
  return 0;
}

static int
AcVfsVnopInactive (void *apRaw)
{
  (void)apRaw;
  return 0;
}

static int
AcVfsVnopReclaim (void *apRaw)
{
  struct vnop_reclaim_args *ap = reinterpret_cast<struct vnop_reclaim_args *> (apRaw);
  vnode_t                   vp = ap->a_vp;
  acmemvfs::Node           *n  = reinterpret_cast<acmemvfs::Node *> (vnode_fsnode (vp));

  if ((n != nullptr) && (gStateLock != nullptr)) {
    IOLockLock (gStateLock);
    if (n->vp == vp) {
      n->vp  = nullptr;
      n->vid = 0u;
    }
    IOLockUnlock (gStateLock);
  }

  vnode_clearfsnode (vp);
  vnode_removefsref (vp);
  return 0;
}

static int
AcVfsVnopReadlink (void *apRaw)
{
  (void)apRaw;
  return EINVAL;
}

static struct vnodeopv_entry_desc gAcVfsVnodeOpEntries[] = {
  {&vnop_default_desc, AcVfsVnopDefault},
  {&vnop_lookup_desc, AcVfsVnopLookup},
  {&vnop_open_desc, AcVfsVnopOpen},
  {&vnop_close_desc, AcVfsVnopClose},
  {&vnop_access_desc, AcVfsVnopAccess},
  {&vnop_getattr_desc, AcVfsVnopGetattr},
  {&vnop_read_desc, AcVfsVnopRead},
  {&vnop_pagein_desc, AcVfsVnopPagein},
  {&vnop_mmap_desc, AcVfsVnopMmap},
  {&vnop_mnomap_desc, AcVfsVnopMnomap},
  {&vnop_readdir_desc, AcVfsVnopReaddir},
  {&vnop_pathconf_desc, AcVfsVnopPathconf},
  {&vnop_getxattr_desc, AcVfsVnopGetxattr},
  {&vnop_listxattr_desc, AcVfsVnopListxattr},
  {&vnop_fsync_desc, AcVfsVnopFsync},
  {&vnop_inactive_desc, AcVfsVnopInactive},
  {&vnop_reclaim_desc, AcVfsVnopReclaim},
  {&vnop_readlink_desc, AcVfsVnopReadlink},
  {nullptr, nullptr},
};

static struct vnodeopv_desc gAcVfsVnodeOpDesc = {
  &gVnodeOpVector,
  gAcVfsVnodeOpEntries,
};

static struct vnodeopv_desc *gAcVfsOpvDescList[] = {
  &gAcVfsVnodeOpDesc,
};

// ---------------------------------------------------------------------------
// VFS operations (vfsops)
// ---------------------------------------------------------------------------

static int
AcVfsMount (mount_t mp, vnode_t devvp, user_addr_t data, vfs_context_t ctx)
{
  if (vfs_isupdate (mp)) {
    return ENOTSUP;
  }

  acmemvfs::MountTree *tree = reinterpret_cast<acmemvfs::MountTree *> ((uintptr_t)data);
  if ((tree == nullptr) || (tree->root () == nullptr)) {
    return EINVAL;
  }

  vfs_setfsprivate (mp, tree);
  vfs_getnewfsid (mp);
  vfs_setlocklocal (mp);

  // Ensure MNT_NOEXEC is clear so dlopen/mmap(PROT_EXEC) works for TrustCache-signed bundles.
  uint64_t flags = (vfs_flags (mp) & ~(uint64_t)MNT_NOEXEC) | MNT_RDONLY | MNT_UNION | MNT_DONTBROWSE | MNT_LOCAL;
  vfs_setflags (mp, flags);

  struct vfsstatfs *sbp = vfs_statfs (mp);
  if (sbp != nullptr) {
    uint64_t blocks = (tree->totalBytes + (kBlockSize - 1u)) / kBlockSize;
    if (blocks == 0ULL) {
      blocks = 1ULL;
    }
    sbp->f_bsize  = kBlockSize;
    sbp->f_iosize = kBlockSize;
    sbp->f_blocks = blocks;
    sbp->f_bfree  = 0ULL;
    sbp->f_bavail = 0ULL;
    sbp->f_bused  = blocks;
    sbp->f_files  = tree->nodeCount;
    sbp->f_ffree  = 0ULL;
    strlcpy (sbp->f_mntfromname, kFsName, sizeof (sbp->f_mntfromname));
  }

  tree->mounted = true;
  return 0;
}

static int
AcVfsStart (mount_t mp, int flags, vfs_context_t ctx)
{
  return 0;
}

static int
AcVfsUnmount (mount_t mp, int mntflags, vfs_context_t ctx)
{
  int flushFlags = ((mntflags & MNT_FORCE) != 0) ? FORCECLOSE : 0;
  int err        = vflush (mp, nullptr, flushFlags);
  if (err != 0) {
    return err;
  }

  acmemvfs::MountTree *tree = reinterpret_cast<acmemvfs::MountTree *> (vfs_fsprivate (mp));
  if (tree != nullptr) {
    tree->mounted = false;
  }
  vfs_setfsprivate (mp, nullptr);
  return 0;
}

static int
AcVfsRoot (mount_t mp, vnode_t *vpp, vfs_context_t ctx)
{
  acmemvfs::MountTree *tree = reinterpret_cast<acmemvfs::MountTree *> (vfs_fsprivate (mp));
  if ((tree == nullptr) || (tree->root () == nullptr)) {
    return ENOENT;
  }
  return AcVfsGetOrCreateVnode (mp, nullptr, nullptr, tree->root (), vpp);
}

static int
AcVfsGetattr (mount_t mp, struct vfs_attr *vfa, vfs_context_t ctx)
{
  acmemvfs::MountTree *tree = reinterpret_cast<acmemvfs::MountTree *> (vfs_fsprivate (mp));
  if ((tree == nullptr) || (vfa == nullptr)) {
    return EINVAL;
  }

  uint64_t blocks = (tree->totalBytes + (kBlockSize - 1u)) / kBlockSize;
  if (blocks == 0ULL) {
    blocks = 1ULL;
  }

  VFSATTR_RETURN (vfa, f_objcount, tree->nodeCount);
  VFSATTR_RETURN (vfa, f_filecount, tree->fileCount);
  VFSATTR_RETURN (vfa, f_dircount, tree->dirCount);
  VFSATTR_RETURN (vfa, f_maxobjcount, acmemvfs::kMaxNodes);
  VFSATTR_RETURN (vfa, f_bsize, kBlockSize);
  VFSATTR_RETURN (vfa, f_iosize, kBlockSize);
  VFSATTR_RETURN (vfa, f_blocks, blocks);
  VFSATTR_RETURN (vfa, f_bfree, 0ULL);
  VFSATTR_RETURN (vfa, f_bavail, 0ULL);
  VFSATTR_RETURN (vfa, f_bused, blocks);
  VFSATTR_RETURN (vfa, f_files, tree->nodeCount);
  VFSATTR_RETURN (vfa, f_ffree, 0ULL);
  VFSATTR_RETURN (vfa, f_fsid, vfs_statfs (mp)->f_fsid);

  if (VFSATTR_IS_ACTIVE (vfa, f_capabilities)) {
    vfa->f_capabilities.capabilities[VOL_CAPABILITIES_FORMAT] =
      VOL_CAP_FMT_2TB_FILESIZE | VOL_CAP_FMT_CASE_SENSITIVE | VOL_CAP_FMT_CASE_PRESERVING;
    vfa->f_capabilities.valid[VOL_CAPABILITIES_FORMAT] =
      VOL_CAP_FMT_2TB_FILESIZE | VOL_CAP_FMT_CASE_SENSITIVE | VOL_CAP_FMT_CASE_PRESERVING;
    vfa->f_capabilities.capabilities[VOL_CAPABILITIES_INTERFACES] = VOL_CAP_INT_ATTRLIST;
    vfa->f_capabilities.valid[VOL_CAPABILITIES_INTERFACES]        = VOL_CAP_INT_ATTRLIST;
    vfa->f_capabilities.capabilities[VOL_CAPABILITIES_RESERVED1]  = 0u;
    vfa->f_capabilities.valid[VOL_CAPABILITIES_RESERVED1]         = 0u;
    vfa->f_capabilities.capabilities[VOL_CAPABILITIES_RESERVED2]  = 0u;
    vfa->f_capabilities.valid[VOL_CAPABILITIES_RESERVED2]         = 0u;
    VFSATTR_SET_SUPPORTED (vfa, f_capabilities);
  }

  if (VFSATTR_IS_ACTIVE (vfa, f_attributes)) {
    bzero (&vfa->f_attributes, sizeof (vfa->f_attributes));
    vfa->f_attributes.validattr.commonattr = ATTR_CMN_NAME | ATTR_CMN_DEVID | ATTR_CMN_FSID | ATTR_CMN_OBJTYPE |
                                             ATTR_CMN_OBJID | ATTR_CMN_OBJPERMANENTID | ATTR_CMN_PAROBJID |
                                             ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_CHGTIME | ATTR_CMN_ACCTIME |
                                             ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK | ATTR_CMN_FLAGS;
    vfa->f_attributes.validattr.volattr =
      ATTR_VOL_CAPABILITIES | ATTR_VOL_ATTRIBUTES | ATTR_VOL_SIZE | ATTR_VOL_SPACEFREE;
    vfa->f_attributes.validattr.dirattr  = ATTR_DIR_LINKCOUNT | ATTR_DIR_ENTRYCOUNT;
    vfa->f_attributes.validattr.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE |
                                           ATTR_FILE_IOBLOCKSIZE | ATTR_FILE_DATALENGTH | ATTR_FILE_DATAALLOCSIZE;
    vfa->f_attributes.nativeattr         = vfa->f_attributes.validattr;
    VFSATTR_SET_SUPPORTED (vfa, f_attributes);
  }

  return 0;
}

static int
AcVfsSync (mount_t mp, int waitfor, vfs_context_t ctx)
{
  return 0;
}

static int
AcVfsVget (mount_t mp, ino64_t ino, vnode_t *vpp, vfs_context_t ctx)
{
  acmemvfs::MountTree *tree = reinterpret_cast<acmemvfs::MountTree *> (vfs_fsprivate (mp));
  if (tree == nullptr) {
    return ENOENT;
  }
  acmemvfs::Node *n = tree->findByIno ((uint64_t)ino);
  if (n == nullptr) {
    return ENOENT;
  }
  return AcVfsGetOrCreateVnode (mp, nullptr, nullptr, n, vpp);
}

static struct vfsops gAcVfsOps = {
  .vfs_mount   = AcVfsMount,
  .vfs_start   = AcVfsStart,
  .vfs_unmount = AcVfsUnmount,
  .vfs_root    = AcVfsRoot,
  .vfs_getattr = AcVfsGetattr,
  .vfs_sync    = AcVfsSync,
  .vfs_vget    = AcVfsVget,
};

// ---------------------------------------------------------------------------
// Mount orchestration (mountroot_post_hook + IOKit start rendezvous)
// ---------------------------------------------------------------------------

static void AcMemVfsMountRootPostHook ();

static void
AcMemVfsChainMountRootHookLocked ()
{
  if (mountroot_post_hook != AcMemVfsMountRootPostHook) {
    gPrevMountRootHook  = mountroot_post_hook;
    mountroot_post_hook = AcMemVfsMountRootPostHook;
  }
}

static bool
AcMemVfsAllMountedLocked ()
{
  if (!gTreesReady || (gMountCount == 0u)) {
    return false;
  }
  for (uint32_t i = 0u; i < gMountCount; i++) {
    const acmemvfs::MountTree *tree = &gMounts[i];
    if ((tree->mountPath[0] == '\0') || (tree->fileCount == 0u)) {
      continue;
    }
    if (!tree->mounted) {
      return false;
    }
  }
  return true;
}

static bool
AcMemVfsHasPendingWorkLocked ()
{
  if (!gTreesReady || (gMountCount == 0u)) {
    return false;
  }
  for (uint32_t i = 0u; i < gMountCount; i++) {
    const acmemvfs::MountTree *tree = &gMounts[i];
    if ((tree->mountPath[0] == '\0') || (tree->fileCount == 0u)) {
      continue;
    }
    if (!tree->mounted && (tree->mountAttempts < kMaxMountRetries)) {
      return true;
    }
  }
  return false;
}

static void
AcMemVfsTryMountAll ()
{
  if (gStateLock == nullptr) {
    return;
  }

  IOLockLock (gStateLock);
  if (!gRootMounted || !gTreesReady || gMountInProgress || !AcMemVfsHasPendingWorkLocked ()) {
    IOLockUnlock (gStateLock);
    return;
  }
  gMountInProgress    = true;
  uint32_t mountCount = gMountCount;
  IOLockUnlock (gStateLock);

  // Register the VFS only after root is mounted so XNU vfsinit() has
  // already populated every vnop_*_desc.vdesc_offset.
  if (!gVfsRegistered) {
    struct vfs_fsentry vfe;
    bzero (&vfe, sizeof (vfe));
    vfe.vfe_vfsops   = &gAcVfsOps;
    vfe.vfe_vopcnt   = 1;
    vfe.vfe_opvdescs = gAcVfsOpvDescList;
    vfe.vfe_flags =
      VFS_TBLTHREADSAFE | VFS_TBLFSNODELOCK | VFS_TBLNOTYPENUM | VFS_TBL64BITREADY | VFS_TBLREADDIR_EXTENDED;
    strlcpy (vfe.vfe_fsname, kFsName, sizeof (vfe.vfe_fsname));

    int err    = vfs_fsadd (&vfe, &gVfsTable);
    gVfsAddErr = err;
    if (err != 0) {
      IOLog ("AcMemVfs: vfs_fsadd(%s) failed: %d\n", kFsName, err);
      IOLockLock (gStateLock);
      gMountInProgress = false;
      IOLockUnlock (gStateLock);
      return;
    }
    gVfsRegistered = true;
    IOLog ("AcMemVfs: registered '%s' VFS\n", kFsName);
  }

  nanotime (&gMountTime);
  if (gMountTime.tv_sec < kFallbackTimestampS) {
    gMountTime.tv_sec  = kFallbackTimestampS;
    gMountTime.tv_nsec = 0;
  }

  for (uint32_t i = 0u; i < mountCount; i++) {
    acmemvfs::MountTree *tree = &gMounts[i];
    if ((tree->mountPath[0] == '\0') || (tree->fileCount == 0u) || tree->mounted ||
        (tree->mountAttempts >= kMaxMountRetries)) {
      continue;
    }

    tree->mountAttempts++;
    int flags     = MNT_RDONLY | MNT_UNION | MNT_DONTBROWSE;
    int err       = vfs_mount_at_path (kFsName, tree->mountPath, nullptr, nullptr, tree, 0u, flags, kKernelMountNoAuth);
    tree->lastErr = err;
    IOLog ("AcMemVfs: union mount %s attempt %u (%u files, %u dirs, %llu B) -> err=%d\n", tree->mountPath,
           tree->mountAttempts, tree->fileCount, tree->dirCount, (unsigned long long)tree->totalBytes, err);
  }

  IOLockLock (gStateLock);
  gMountInProgress = false;
  IOLockUnlock (gStateLock);
}

static void
AcMemVfsMountRootPostHook ()
{
  if (gPrevMountRootHook != nullptr) {
    gPrevMountRootHook ();
  }

  if (gStateLock != nullptr) {
    IOLockLock (gStateLock);
    gHookCallCount++;
    gHookFired   = true;
    gRootMounted = true;
    IOLockUnlock (gStateLock);
  }

  AcMemVfsTryMountAll ();
}

static bool
ReadPropString (IOService *provider, const char *key, char *outBuf, size_t outCap)
{
  OSObject *obj = provider->getProperty (key);
  if (obj == nullptr) {
    return false;
  }
  if (OSString *str = OSDynamicCast (OSString, obj)) {
    strlcpy (outBuf, str->getCStringNoCopy (), outCap);
    return outBuf[0] != '\0';
  }
  if (OSData *data = OSDynamicCast (OSData, obj)) {
    unsigned int len = data->getLength ();
    if (len == 0u) {
      return false;
    }
    const char *bytes = reinterpret_cast<const char *> (data->getBytesNoCopy ());
    size_t      copy  = (len < (outCap - 1u)) ? len : (outCap - 1u);
    memcpy (outBuf, bytes, copy);
    outBuf[copy] = '\0';
    return outBuf[0] != '\0';
  }
  return false;
}

static bool
ReadPropU32 (IOService *provider, const char *key, uint32_t *outVal)
{
  OSObject *obj = provider->getProperty (key);
  if (obj == nullptr) {
    return false;
  }
  if (OSNumber *num = OSDynamicCast (OSNumber, obj)) {
    *outVal = num->unsigned32BitValue ();
    return true;
  }
  if (OSData *data = OSDynamicCast (OSData, obj)) {
    if (data->getLength () >= sizeof (uint32_t)) {
      memcpy (outVal, data->getBytesNoCopy (), sizeof (uint32_t));
      return true;
    }
  }
  return false;
}

} // namespace

// ---------------------------------------------------------------------------
// Kext lifecycle hooks
// ---------------------------------------------------------------------------

extern "C" kern_return_t
AcMemVfsKmodStart (kmod_info_t *ki, void *data)
{
  gStateLock = IOLockAlloc ();
  if (gStateLock == nullptr) {
    return KERN_RESOURCE_SHORTAGE;
  }

  IOLockLock (gStateLock);
  AcMemVfsChainMountRootHookLocked ();
  IOLockUnlock (gStateLock);

  IOLog ("AcMemVfs: chained mountroot_post_hook (deferred vfs_fsadd)\n");
  return KERN_SUCCESS;
}

extern "C" kern_return_t
AcMemVfsKmodStop (kmod_info_t *ki, void *data)
{
  // Refuse unload while registered in mountroot_post_hook / VFS table.
  return KERN_FAILURE;
}

// ---------------------------------------------------------------------------
// IOKit provider driver: reads overlay specification from ADT node
// ---------------------------------------------------------------------------

class AcMemVfs : public IOService {
OSDeclareDefaultStructors (AcMemVfs)

  public : bool start (IOService *provider) override;
  void stop (IOService *provider) override;
  void free () override;

private:
  static void pollTimerAction (OSObject *owner, IOTimerEventSource *sender);
  void        handlePollTick ();

  IOWorkLoop         *mWorkLoop  = nullptr;
  IOTimerEventSource *mPollTimer = nullptr;
};

OSDefineMetaClassAndStructors (AcMemVfs, IOService)

  void AcMemVfs::pollTimerAction (OSObject *owner, IOTimerEventSource *sender)
{
  (void)sender;
  if (AcMemVfs *self = OSDynamicCast (AcMemVfs, owner)) {
    self->handlePollTick ();
  }
}

void
AcMemVfs::handlePollTick ()
{
  if (gStateLock == nullptr) {
    return;
  }

  IOLockLock (gStateLock);
  gPollTickCount++;
  if (AcMemVfsAllMountedLocked () || !AcMemVfsHasPendingWorkLocked ()) {
    IOLockUnlock (gStateLock);
    return;
  }
  if (!gHookFired) {
    // Re-chain in case BootCache (BC_load) overwrote mountroot_post_hook after kmod_start.
    AcMemVfsChainMountRootHookLocked ();
  }
  bool hookFired = gHookFired;
  IOLockUnlock (gStateLock);

  if (hookFired) {
    // Hook already ran; retry any mount that failed on an earlier attempt.
    AcMemVfsTryMountAll ();
  } else if (vnode_t rootVp = vfs_rootvnode ()) {
    vnode_put (rootVp);
    // Do not race bsd_init() between rootvnode assignment and mountroot_post_hook
    // (APFS sealed root / imageboot pivot). Only fall back after mountroot_post_hook
    // clearly failed to fire (e.g. if start() ran late after bsd_init completed).
    IOLockLock (gStateLock);
    gRootSeenTicks++;
    bool triggerFallback = (!gHookFired && (gRootSeenTicks >= kFallbackDelayTicks));
    if (triggerFallback) {
      gRootMounted = true;
    }
    IOLockUnlock (gStateLock);

    if (triggerFallback) {
      AcMemVfsTryMountAll ();
    }
  }

  IOLockLock (gStateLock);
  bool stillPending = AcMemVfsHasPendingWorkLocked ();
  IOLockUnlock (gStateLock);

  if (stillPending && (mPollTimer != nullptr)) {
    mPollTimer->setTimeoutMS (20u);
  }
}

void
AcMemVfs::stop (IOService *provider)
{
  if (mPollTimer != nullptr) {
    mPollTimer->cancelTimeout ();
    if (mWorkLoop != nullptr) {
      mWorkLoop->removeEventSource (mPollTimer);
    }
    mPollTimer->release ();
    mPollTimer = nullptr;
  }
  if (mWorkLoop != nullptr) {
    mWorkLoop->release ();
    mWorkLoop = nullptr;
  }
  IOService::stop (provider);
}

void
AcMemVfs::free ()
{
  if (mPollTimer != nullptr) {
    mPollTimer->release ();
    mPollTimer = nullptr;
  }
  if (mWorkLoop != nullptr) {
    mWorkLoop->release ();
    mWorkLoop = nullptr;
  }
  IOService::free ();
}

bool
AcMemVfs::start (IOService *provider)
{
  if (!IOService::start (provider)) {
    return false;
  }

  if (gStateLock == nullptr) {
    IOLog ("AcMemVfs: state lock not initialized\n");
    return false;
  }

  IOLockLock (gStateLock);
  if (gTreesReady) {
    IOLockUnlock (gStateLock);
    return true;
  }

  uint32_t mCount = 0u;
  for (uint32_t i = 0u; i < acmemvfs::kMaxMounts; i++) {
    char key[32];
    char path[acmemvfs::kMaxPathLen];
    snprintf (key, sizeof (key), "mount-%u", i);
    if (!ReadPropString (provider, key, path, sizeof (path))) {
      break;
    }
    gMounts[mCount].init (path);
    mCount++;
  }

  if (mCount == 0u) {
    IOLog ("AcMemVfs: no mount-0 property found on ADT node\n");
    IOLockUnlock (gStateLock);
    return false;
  }

  uint32_t loadedFiles = 0u;
  for (uint32_t i = 0u; i < acmemvfs::kMaxNodes; i++) {
    char pathKey[32];
    char dataKey[32];
    char modeKey[32];
    char mountKey[32];
    char relPath[acmemvfs::kMaxPathLen];

    snprintf (pathKey, sizeof (pathKey), "file-%u-path", i);
    if (!ReadPropString (provider, pathKey, relPath, sizeof (relPath))) {
      break;
    }

    snprintf (dataKey, sizeof (dataKey), "file-%u-data", i);
    OSData *blob = OSDynamicCast (OSData, provider->getProperty (dataKey));
    if (blob == nullptr) {
      IOLog ("AcMemVfs: missing %s for %s\n", dataKey, relPath);
      continue;
    }

    uint32_t mountIdx = 0u;
    snprintf (mountKey, sizeof (mountKey), "file-%u-mount", i);
    ReadPropU32 (provider, mountKey, &mountIdx);
    if (mountIdx >= mCount) {
      IOLog ("AcMemVfs: file-%u mount index %u out of range\n", i, mountIdx);
      continue;
    }

    uint32_t mode = acmemvfs::kDefaultRegMode;
    snprintf (modeKey, sizeof (modeKey), "file-%u-mode", i);
    ReadPropU32 (provider, modeKey, &mode);

    const uint8_t *bytes = reinterpret_cast<const uint8_t *> (blob->getBytesNoCopy ());
    uint64_t       len   = blob->getLength ();

    if (!gMounts[mountIdx].addFile (relPath, bytes, len, mode)) {
      IOLog ("AcMemVfs: failed to insert %s into %s\n", relPath, gMounts[mountIdx].mountPath);
      continue;
    }

    if (gRetainedBlobCount < kMaxRetainedBlobs) {
      blob->retain ();
      gRetainedBlobs[gRetainedBlobCount++] = blob;
      // Remove the raw binary blob from the public IORegistry table once retained so
      // userspace IORegistry enumeration does not serialize multi-megabyte overlays.
      provider->removeProperty (dataKey);
    }
    loadedFiles++;
  }

  gMountCount = mCount;
  gTreesReady = (loadedFiles > 0u);
  if (!gHookFired) {
    AcMemVfsChainMountRootHookLocked ();
  }
  IOLockUnlock (gStateLock);

  IOLog ("AcMemVfs: staged %u overlay mount(s), %u file(s)\n", mCount, loadedFiles);
  AcMemVfsTryMountAll ();

  IOLockLock (gStateLock);
  bool needPoll = AcMemVfsHasPendingWorkLocked ();
  IOLockUnlock (gStateLock);

  if (needPoll) {
    mWorkLoop = IOWorkLoop::workLoop ();
    if (mWorkLoop != nullptr) {
      mPollTimer = IOTimerEventSource::timerEventSource (this, pollTimerAction);
      if ((mPollTimer != nullptr) && (mWorkLoop->addEventSource (mPollTimer) == kIOReturnSuccess)) {
        mPollTimer->setTimeoutMS (20u);
      }
    }
  }

  registerService ();
  return true;
}
