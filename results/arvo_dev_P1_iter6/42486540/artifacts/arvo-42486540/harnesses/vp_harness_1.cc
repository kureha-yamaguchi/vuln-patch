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

// H2: drive the fuzzed HFS+ image into hfs_cat_traverse through the
// directory-walk path (hfs_dir_open_meta) rather than the PoC's
// hfs_find_highest_inum path. The open itself already re-enters
// hfs_cat_traverse via hfs_find_highest_inum (same anchor as the PoC),
// so we keep the exact bytes->mem_open mapping of the reference harness;
// then, after open, we additionally enumerate directories via
// tsk_fs_dir_open_meta on several addresses carved from the fuzz bytes,
// re-entering hfs_cat_traverse with a different (key-search / leaf) walk
// that trusts the same unvalidated catalog header fields.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  // Same bytes-to-API mapping as the reference harness: the raw buffer
  // is the backing image. This keeps the recorded PoC a valid seed.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Use autodetect so the HFS+ opener (hfs_open) is reached with test=1,
  // exactly as the crash chain did. hfs_open calls hfs_find_highest_inum
  // -> hfs_cat_traverse during open (this re-finds the anchor region),
  // and succeeds/fails based on the fuzzer-controlled catalog header.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Carve a few candidate directory addresses from the fuzz bytes and
    // drive the DIRECTORY-WALK route into hfs_cat_traverse. We do NOT
    // clamp these: the point is to let the B-tree walk run on arbitrary
    // starting inums against a catalog whose header/node arithmetic was
    // never validated. tsk_fs_dir_open_meta -> hfs_dir_open_meta ->
    // hfs_cat_traverse (key-search callback).
    TSK_INUM_T addrs[5];
    size_t n = 0;

    // Always walk the root directory first (natural directory enumeration).
    addrs[n++] = fs->root_inum;

    // Then addresses carved directly from the input bytes, so libFuzzer's
    // mutations of the PoC vary which catalog nodes/records get visited.
    if (size >= 4) {
      uint32_t a0 = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                    ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
      addrs[n++] = (TSK_INUM_T)a0;
    }
    if (size >= 8) {
      uint32_t a1 = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                    ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
      addrs[n++] = (TSK_INUM_T)a1;
    }
    // Well-known HFS+ root CNID and the first/last inums the FS declares.
    addrs[n++] = (TSK_INUM_T)2;       // HFS+ kHFSRootFolderID
    addrs[n++] = fs->last_inum;

    for (size_t i = 0; i < n; ++i) {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addrs[i]);
      if (dir != nullptr) {
        // Touch the walk results so the enumeration actually resolves
        // records (further record-offset arithmetic in the same region).
        size_t cnt = tsk_fs_dir_getsize(dir);
        for (size_t j = 0; j < cnt; ++j) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      } else {
        tsk_error_reset();
      }
    }

    fs->close(fs);
  } else {
    tsk_error_reset();
  }

  img->close(img);
  return 0;
}