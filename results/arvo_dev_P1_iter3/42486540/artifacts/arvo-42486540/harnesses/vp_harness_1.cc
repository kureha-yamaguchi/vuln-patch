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

// H2: drive the parsed HFS catalog state into hfs_dir_open_meta ->
// hfs_cat_traverse through the directory-enumeration public API, a path
// distinct from the find_highest_inum one the recorded PoC exercised.
//
// Anchor: pass (data, size) to tsk_fs_open_img exactly as the reference
// harness does, so the recorded PoC remains a valid seed and the catalog
// B-tree header nodesize / per-node record offset tables stay attacker
// controlled. Then diverge: instead of (only) fls, walk directories via
// tsk_fs_dir_open / tsk_fs_dir_open_meta, which route into hfs_dir_open_meta,
// the third caller of hfs_cat_traverse. We also carve an inum from the first
// bytes and feed the full 64-bit range into tsk_fs_dir_open_meta so the
// node-selection / record-offset assumptions in the shared traversal are
// exercised for arbitrary (unclamped) directory CNIDs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Open the filesystem from the fuzz bytes using the same mapping as the
  // reference harness; hfs_open (within tsk_fs_open_img_decrypt) parses the
  // catalog B-tree header during open. Note: open itself already invokes
  // hfs_find_highest_inum -> hfs_cat_traverse, which can return NULL on
  // failure, so some inputs won't produce a usable fs. That's fine; the
  // mutator will reach inputs that open cleanly but have malformed catalog
  // nodes that only blow up during directory enumeration.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // Carve a directory inum from the first bytes of the input. Give the
  // traversal the whole 64-bit range (do NOT clamp to valid metadata
  // addresses) so hfs_dir_open_meta -> hfs_cat_traverse node selection and
  // record-offset indexing is driven with attacker-controlled values.
  TSK_INUM_T carved_addr = 0;
  if (size >= 8) {
    for (int i = 0; i < 8; ++i)
      carved_addr = (carved_addr << 8) | (TSK_INUM_T)data[i];
  } else {
    carved_addr = fs->root_inum;
  }

  // Route 1: directory enumeration starting at root ("/") drives
  // hfs_dir_open_meta on the root directory CNID -> hfs_cat_traverse over
  // the mutated catalog nodes along a different public entry point than the
  // find_highest_inum crash path.
  {
    TSK_FS_DIR *dir = tsk_fs_dir_open(fs, "/");
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Walk a bounded prefix of the entries; each tsk_fs_dir_get can touch
      // the catalog records again.
      for (size_t i = 0; i < n && i < 256; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
  }

  // Route 2: open a directory by an attacker-carved CNID directly. This is
  // the most direct public path into hfs_dir_open_meta with an unconstrained
  // address, exercising the node-selection / record-offset table read inside
  // the shared traversal for arbitrary catalog node ids.
  {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, carved_addr);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n && i < 256; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
  }

  fs->close(fs);
  img->close(img);
  return 0;
}