/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "AcMemVfsTree.hpp"

#include <assert.h>
#include <stdio.h>

int
main ()
{
  static const uint8_t kPlistBytes[] = "<plist/>";
  static const uint8_t kBinBytes[]   = {0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01};

  acmemvfs::MountTree tree;
  tree.init ("/System/Library/Extensions");

  assert (tree.root () != nullptr);
  assert (tree.root ()->ino == acmemvfs::kRootIno);
  assert (tree.root ()->isDir == true);
  assert (tree.dirCount == 1u);
  assert (tree.fileCount == 0u);

  assert (tree.addFile ("SynthBundle.bundle/Contents/Info.plist", kPlistBytes, sizeof (kPlistBytes) - 1u, 0644u));
  assert (tree.addFile ("SynthBundle.bundle/Contents/MacOS/SynthBundle", kBinBytes, sizeof (kBinBytes), 0755u));

  // Verify structure and counts: root + SynthBundle.bundle + Contents + MacOS = 4 dirs, 2 files.
  assert (tree.dirCount == 4u);
  assert (tree.fileCount == 2u);
  assert (tree.nodeCount == 6u);
  assert (tree.totalBytes == (sizeof (kPlistBytes) - 1u) + sizeof (kBinBytes));

  // Verify path lookup and attributes.
  const acmemvfs::Node *plist = tree.lookupPath ("SynthBundle.bundle/Contents/Info.plist");
  assert ((plist != nullptr) && !plist->isDir && (plist->mode == 0644u));
  assert ((plist->size == sizeof (kPlistBytes) - 1u) && (plist->data == kPlistBytes));

  const acmemvfs::Node *bin = tree.lookupPath ("/SynthBundle.bundle/Contents/MacOS/SynthBundle");
  assert ((bin != nullptr) && !bin->isDir && (bin->mode == 0755u));
  assert ((bin->size == sizeof (kBinBytes)) && (bin->data == kBinBytes));

  // Verify inode lookup and dotdot navigation.
  assert (tree.findByIno (bin->ino) == bin);
  assert (tree.lookupPath ("SynthBundle.bundle/Contents/MacOS/../Info.plist") == plist);
  assert (tree.lookupPath ("NonExistent.bundle") == nullptr);

  // Verify rejection of invalid paths and file/dir collisions.
  assert (!tree.addFile ("", kPlistBytes, 1u, 0644u));
  assert (!tree.addFile ("../escape", kPlistBytes, 1u, 0644u));
  assert (!tree.addFile ("SynthBundle.bundle", kPlistBytes, 1u, 0644u));
  assert (!tree.addFile ("SynthBundle.bundle/Contents/Info.plist/child", kPlistBytes, 1u, 0644u));

  // Verify in-place replacement of an existing file.
  static const uint8_t kNewPlist[] = "<plist version=\"1.0\"/>";
  assert (tree.addFile ("SynthBundle.bundle/Contents/Info.plist", kNewPlist, sizeof (kNewPlist) - 1u, 0600u));
  assert (tree.fileCount == 2u);
  assert (plist->size == sizeof (kNewPlist) - 1u);
  assert (plist->mode == 0600u);
  assert (tree.totalBytes == (sizeof (kNewPlist) - 1u) + sizeof (kBinBytes));

  printf ("AcMemVfsTest: PASS\n");
  return 0;
}
