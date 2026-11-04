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

#ifndef FSTYPE
#error Define FSTYPE as a valid value of TSK_FS_TYPE_ENUM.
#endif

namespace {

struct WalkState {
  unsigned count;
};

static TSK_WALK_RET_ENUM dir_cb(TSK_FS_FILE *fs_file, const char * /*path*/,
                                void *ptr) {
  WalkState *st = static_cast<WalkState *>(ptr);
  if (++st->count > 256)
    return TSK_WALK_STOP;
  if (fs_file != nullptr && fs_file->meta != nullptr &&
      fs_file->meta->type == TSK_FS_META_TYPE_REG) {
    char buf[512];
    tsk_fs_file_read(fs_file, 0, buf, sizeof(buf), TSK_FS_FILE_READ_FLAG_NONE);
  }
  return TSK_WALK_CONT;
}

static TSK_WALK_RET_ENUM meta_cb(TSK_FS_FILE *fs_file, void *ptr) {
  WalkState *st = static_cast<WalkState *>(ptr);
  if (++st->count > 128)
    return TSK_WALK_STOP;
  (void)fs_file;
  return TSK_WALK_CONT;
}

static void exercise_fs(TSK_FS_INFO *fs) {
  WalkState st;
  st.count = 0;
  tsk_fs_dir_walk(fs, fs->root_inum,
                  (TSK_FS_DIR_WALK_FLAG_ENUM)(TSK_FS_DIR_WALK_FLAG_ALLOC |
                                              TSK_FS_DIR_WALK_FLAG_UNALLOC |
                                              TSK_FS_DIR_WALK_FLAG_RECURSE),
                  dir_cb, &st);

  if (fs->last_inum >= fs->first_inum) {
    TSK_INUM_T end = fs->first_inum + 64;
    if (end > fs->last_inum)
      end = fs->last_inum;
    st.count = 0;
    tsk_fs_meta_walk(fs, fs->first_inum, end,
                     (TSK_FS_META_FLAG_ENUM)(TSK_FS_META_FLAG_ALLOC |
                                             TSK_FS_META_FLAG_UNALLOC),
                     meta_cb, &st);
  }

  TSK_FS_FILE *f = tsk_fs_file_open(fs, nullptr, "/.journal");
  if (f != nullptr)
    tsk_fs_file_close(f);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // New route: volume-system detection, then per-partition fs open via
  // tsk_fs_open_vol -> tsk_fs_open_vol_decrypt -> hfs_open -> hfs_cat_traverse.
  TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
  if (vs != nullptr) {
    TSK_PNUM_T n = vs->part_count;
    if (n > 16)
      n = 16;
    for (TSK_PNUM_T i = 0; i < n; ++i) {
      const TSK_VS_PART_INFO *part = tsk_vs_part_get(vs, i);
      if (part == nullptr)
        continue;
      TSK_FS_INFO *pfs = tsk_fs_open_vol(part, FSTYPE);
      if (pfs != nullptr) {
        exercise_fs(pfs);
        pfs->close(pfs);
      }
    }
    tsk_vs_close(vs);
  }
  tsk_error_reset();

  // Anchor: same mapping as the reference harness.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  if (fs != nullptr) {
    exercise_fs(fs);
    fs->close(fs);
  }

  img->close(img);
  return 0;
}