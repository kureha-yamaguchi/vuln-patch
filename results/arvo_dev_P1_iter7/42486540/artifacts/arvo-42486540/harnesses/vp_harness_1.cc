// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H2: hfs_dir_open_meta -> hfs_cat_traverse.
//
// Route: tsk_fs_open_img (HFS+ auto-detect, same bytes-to-API mapping as the
// reference harness) -> hfs_open succeeds, then drive the directory-open public
// API tsk_fs_dir_open_meta(fs, inum) which reaches hfs_dir_open_meta ->
// hfs_cat_traverse. The vulnerable catalog-node parsing (num_rec / rec_off /
// key-length fields read against a tsk_malloc(nodesize) buffer) is exercised on
// the leaf-record traversal path rather than the highest-inum scan.
//
// The PoC is passed to mem_open(data, size) exactly as the reference harness
// does: no length prefix, no re-encoding. The inum we probe with is carved from
// the fuzz bytes themselves so libFuzzer can steer the directory lookup toward
// different catalog nodes; the root inum is also used directly so that the
// recorded PoC (which already parses as an HFS+ volume) immediately drives a
// catalog traversal.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Same bytes-to-API mapping as the reference harness: try HFS detection
  // against the in-memory image. Use the dedicated HFS detect type so the
  // image is routed into hfs_open regardless of what else might match.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // Carve a candidate inode number from the tail of the fuzz input. Give
  // libFuzzer the whole 64-bit range (no clamping) so it can select arbitrary
  // catalog nodes to walk during the directory-open traversal.
  TSK_INUM_T carved_inum = 0;
  if (size >= 8) {
    const uint8_t *p = data + (size - 8);
    carved_inum = ((TSK_INUM_T)p[0]) |
                  ((TSK_INUM_T)p[1] << 8) |
                  ((TSK_INUM_T)p[2] << 16) |
                  ((TSK_INUM_T)p[3] << 24) |
                  ((TSK_INUM_T)p[4] << 32) |
                  ((TSK_INUM_T)p[5] << 40) |
                  ((TSK_INUM_T)p[6] << 48) |
                  ((TSK_INUM_T)p[7] << 56);
  }

  // Primary route: open the root directory via the public meta-open API, which
  // dispatches into hfs_dir_open_meta -> hfs_cat_traverse. This is the anchor
  // that the PoC-shaped image will already satisfy.
  {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr)
      tsk_fs_dir_close(dir);
  }

  // Exploration: drive the same parsed HFS+ state through the catalog
  // traversal at an attacker-chosen inode. hfs_dir_open_meta trusts the same
  // node-internal offsets for whatever leaf/index nodes this lookup walks.
  {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, carved_inum);
    if (dir != nullptr)
      tsk_fs_dir_close(dir);
  }

  // A second sibling entry point into the same traversal: metadata file open,
  // which for HFS+ also consults the catalog B-tree.
  {
    TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, carved_inum);
    if (file != nullptr)
      tsk_fs_file_close(file);
  }

  fs->close(fs);
  img->close(img);
  return 0;
}