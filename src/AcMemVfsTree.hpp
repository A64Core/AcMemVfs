/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef AC_MEM_VFS_TREE_HPP_
#define AC_MEM_VFS_TREE_HPP_

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace acmemvfs {

static constexpr uint32_t kMaxNameLen     = 128u;
static constexpr uint32_t kMaxPathLen     = 256u;
static constexpr uint32_t kMaxMounts      = 8u;
static constexpr uint32_t kMaxNodes       = 128u;
static constexpr uint32_t kDefaultDirMode = 0755u;
static constexpr uint32_t kDefaultRegMode = 0644u;
static constexpr uint64_t kRootIno        = 2ULL;

struct Node {
  uint64_t       ino;
  bool           isDir;
  uint32_t       mode;
  char           name[kMaxNameLen];
  uint32_t       nameLen;
  const uint8_t *data;
  uint64_t       size;
  Node          *parent;
  Node          *firstChild;
  Node          *nextSibling;
  uint32_t       childCount;
  uint32_t       subdirCount;
  // Runtime VFS binding (opaque to host unit tests).
  void    *vp;
  uint32_t vid;
  bool     allocating;
};

struct MountTree {
  char     mountPath[kMaxPathLen];
  Node     nodes[kMaxNodes];
  uint32_t nodeCount;
  uint32_t fileCount;
  uint32_t dirCount;
  uint64_t totalBytes;
  bool     mounted;
  int32_t  lastErr;
  uint32_t mountAttempts;

  void init (const char *path)
  {
    memset (this, 0, sizeof (*this));
    if (path != nullptr) {
      size_t len = strlen (path);
      if (len >= kMaxPathLen) {
        len = kMaxPathLen - 1u;
      }
      memcpy (mountPath, path, len);
      mountPath[len] = '\0';
    }
    Node *root    = &nodes[0];
    root->ino     = kRootIno;
    root->isDir   = true;
    root->mode    = kDefaultDirMode;
    root->name[0] = '\0';
    root->nameLen = 0u;
    root->parent  = root;
    nodeCount     = 1u;
    dirCount      = 1u;
  }

  Node *root ()
  {
    return (nodeCount > 0u) ? &nodes[0] : nullptr;
  }

  const Node *root () const
  {
    return (nodeCount > 0u) ? &nodes[0] : nullptr;
  }

  Node *findChild (Node *dir, const char *name, size_t nameLen) const
  {
    if ((dir == nullptr) || !dir->isDir || (name == nullptr) || (nameLen == 0u)) {
      return nullptr;
    }
    for (Node *c = dir->firstChild; c != nullptr; c = c->nextSibling) {
      if ((c->nameLen == nameLen) && (memcmp (c->name, name, nameLen) == 0)) {
        return c;
      }
    }
    return nullptr;
  }

  Node *findByIno (uint64_t ino)
  {
    if ((ino < kRootIno) || ((ino - kRootIno) >= nodeCount)) {
      return nullptr;
    }
    return &nodes[ino - kRootIno];
  }

  bool addFile (const char *relPath, const uint8_t *data, uint64_t size, uint32_t mode)
  {
    if ((nodeCount == 0u) || (relPath == nullptr) || ((data == nullptr) && (size > 0u))) {
      return false;
    }

    const char *p = relPath;
    while (*p == '/') {
      p++;
    }
    if (*p == '\0') {
      return false;
    }

    Node *cur = &nodes[0];
    while (*p != '\0') {
      const char *seg = p;
      while ((*p != '\0') && (*p != '/')) {
        p++;
      }
      size_t segLen = (size_t)(p - seg);
      while (*p == '/') {
        p++;
      }
      bool isLast = (*p == '\0');

      if ((segLen == 0u) || (segLen >= kMaxNameLen)) {
        return false;
      }
      if (((segLen == 1u) && (seg[0] == '.')) || ((segLen == 2u) && (seg[0] == '.') && (seg[1] == '.'))) {
        return false;
      }

      Node *existing = findChild (cur, seg, segLen);
      if (isLast) {
        if (existing != nullptr) {
          if (existing->isDir) {
            return false;
          }
          // Replace existing file contents in place.
          totalBytes -= existing->size;
          existing->data = data;
          existing->size = size;
          existing->mode = (mode != 0u) ? (mode & 07777u) : kDefaultRegMode;
          totalBytes += size;
          return true;
        }
        Node *leaf = allocChild (cur, seg, segLen, false, (mode != 0u) ? (mode & 07777u) : kDefaultRegMode);
        if (leaf == nullptr) {
          return false;
        }
        leaf->data = data;
        leaf->size = size;
        fileCount++;
        totalBytes += size;
        return true;
      }

      if (existing != nullptr) {
        if (!existing->isDir) {
          return false;
        }
        cur = existing;
      } else {
        Node *dir = allocChild (cur, seg, segLen, true, kDefaultDirMode);
        if (dir == nullptr) {
          return false;
        }
        dirCount++;
        cur = dir;
      }
    }
    return false;
  }

  const Node *lookupPath (const char *relPath) const
  {
    if ((nodeCount == 0u) || (relPath == nullptr)) {
      return nullptr;
    }
    const char *p = relPath;
    while (*p == '/') {
      p++;
    }
    const Node *cur = &nodes[0];
    while (*p != '\0') {
      const char *seg = p;
      while ((*p != '\0') && (*p != '/')) {
        p++;
      }
      size_t segLen = (size_t)(p - seg);
      while (*p == '/') {
        p++;
      }
      if (segLen == 0u) {
        continue;
      }
      if ((segLen == 1u) && (seg[0] == '.')) {
        continue;
      }
      if ((segLen == 2u) && (seg[0] == '.') && (seg[1] == '.')) {
        cur = (cur->parent != nullptr) ? cur->parent : cur;
        continue;
      }
      cur = findChild (const_cast<Node *> (cur), seg, segLen);
      if (cur == nullptr) {
        return nullptr;
      }
    }
    return cur;
  }

private:
  Node *allocChild (Node *parent, const char *name, size_t nameLen, bool isDir, uint32_t mode)
  {
    if ((parent == nullptr) || !parent->isDir || (nodeCount >= kMaxNodes) || (nameLen == 0u) ||
        (nameLen >= kMaxNameLen)) {
      return nullptr;
    }
    Node *n    = &nodes[nodeCount];
    n->ino     = kRootIno + nodeCount;
    n->isDir   = isDir;
    n->mode    = mode;
    n->nameLen = (uint32_t)nameLen;
    memcpy (n->name, name, nameLen);
    n->name[nameLen] = '\0';
    n->parent        = parent;
    nodeCount++;

    // Append to end of parent's child list to keep deterministic directory order.
    if (parent->firstChild == nullptr) {
      parent->firstChild = n;
    } else {
      Node *tail = parent->firstChild;
      while (tail->nextSibling != nullptr) {
        tail = tail->nextSibling;
      }
      tail->nextSibling = n;
    }
    parent->childCount++;
    if (isDir) {
      parent->subdirCount++;
    }
    return n;
  }
};

} // namespace acmemvfs

#endif // AC_MEM_VFS_TREE_HPP_
