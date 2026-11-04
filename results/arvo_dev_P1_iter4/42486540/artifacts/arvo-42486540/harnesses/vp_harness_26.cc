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

// H6: tsk_fs_open_img_decrypt (autodetect loop).
//
// Route: feed the raw fuzz bytes to the public tsk_fs_open_img() with
// TSK_FS_TYPE_DETECT.  During autodetection the HFS opener runs and reaches
// hfs_cat_traverse through hfs_find_highest_inum -- the same unchecked
// catalog node-size / record-offset assumption named in the crash.
//
// This keeps the reference harness's byte-to-API mapping EXACTLY: the entire
// (data, size) buffer is handed to mem_open() and then to tsk_fs_open_img()
// with no prefix consumed, no re-encoding, no length header.  The only
// difference from the accepted harnesses is the autodetect dispatch gate
// (TSK_FS_TYPE_DETECT instead of a fixed HFS type) and the directory-walk
// exploration added after a successful open, which drives the same parsed
// state through hfs_dir_open_meta / tsk_fs_dir_* -- functions the existing
// HFS-typed harness does not exercise via the detection path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  // Same construction as the reference harness: the whole buffer is the image.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: autodetect dispatch.  This is the shared gate (H6) that blindly
  // tries every FS opener, including hfs_open, on arbitrary bytes.  The PoC
  // bytes flow here unchanged, so the recorded crash still fires inside the
  // HFS branch during autodetection on the vulnerable build.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // EXPLORE: if an FS was detected, drive the same parsed state deeper via
    // the directory-enumeration path (hfs_dir_open_meta -> hfs_cat_traverse)
    // and the metadata-open path, exercising the record-offset arithmetic on
    // a different call chain than hfs_find_highest_inum.

    // Walk the root directory tree.
    TSK_FS_DIR *root_dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (root_dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(root_dir);
      // Bound the amount of per-input work so the fuzzer stays fast.
      if (n > 256)
        n = 256;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(root_dir, i);
        if (f != nullptr) {
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(root_dir);
    }

    // Open a few metadata entries by inode number carved from the fuzz bytes,
    // driving tsk_fs_file_open_meta over attacker-influenced CNIDs.  These
    // reach hfs catalog lookups (hfs_cat_get_record_offset -> hfs_cat_traverse)
    // on the leaf/lookup branch rather than the highest-inum scan.
    TSK_INUM_T base = fs->first_inum;
    for (int k = 0; k < 4 && size >= (size_t)(k * 4 + 4); ++k) {
      uint32_t raw = (uint32_t)data[k * 4] |
                     ((uint32_t)data[k * 4 + 1] << 8) |
                     ((uint32_t)data[k * 4 + 2] << 16) |
                     ((uint32_t)data[k * 4 + 3] << 24);
      TSK_INUM_T inum = base + (TSK_INUM_T)raw;
      if (inum > fs->last_inum)
        inum = fs->root_inum;
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inum);
      if (mf != nullptr) {
        tsk_fs_file_close(mf);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}