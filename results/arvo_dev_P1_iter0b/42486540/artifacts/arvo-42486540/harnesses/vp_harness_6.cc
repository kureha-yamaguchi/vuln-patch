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

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Root-cause analysis for the heap-buffer-overflow in hfs_cat_traverse
// (tsk/fs/hfs.c:839, READ of size 1).
//
// ROOT CAUSE: hfs_cat_traverse allocates a node buffer of size
//   nodesize = tsk_getu16(fs->endian, hfs->catalog_header.nodesize)
// taken verbatim from on-disk metadata.  It then reads/indexes into that
// buffer while trusting *other* on-disk fields (record offsets computed from
// node[nodesize - (rec+1)*2], num_rec, key lengths, etc.) that are NOT
// constrained to fit inside nodesize.  Any traversal of the catalog B-tree
// along ANY entry path can walk off the end of that buffer when the on-disk
// offsets/lengths disagree with the allocated nodesize.
//
// The reported PoC reaches hfs_cat_traverse through hfs_open ->
// hfs_find_highest_inum (the "go to far right of catalog" path).  That path is
// already covered.  The other documented callers of hfs_cat_traverse are:
//   - hfs_cat_get_record_offset   (name/key lookups)
//   - hfs_dir_open_meta           (directory enumeration)
// Both of these are reached by *walking the filesystem* once it opens:
// tsk_fs_dir_open_meta / tsk_fs_file_open_meta drive hfs_dir_open_meta and
// catalog record lookups, hitting hfs_cat_traverse along a DIFFERENT entry
// path than hfs_find_highest_inum.  So:
//
//   ANCHOR: feed (data,size) to mem_open + tsk_fs_open_img exactly as the
//           reference harness, forcing HFS so hfs_open -> hfs_find_highest_inum
//           -> hfs_cat_traverse (the original crash path) is exercised.
//
//   EXPLORE: if the FS opens, drive the *other* catalog-traversal entry points
//           (directory open/meta, path2inum, file-meta open across a range of
//           inums) so hfs_cat_get_record_offset / hfs_dir_open_meta route into
//           hfs_cat_traverse with record-offset / key-length driven indexing.
//           A sibling overflow there has the same root cause but a different
//           innermost frame.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: force the HFS opener so we exercise the exact crash path
  // (hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse).  Using the
  // explicit HFS type keeps the PoC's byte->API mapping identical to the
  // reference harness (which used FSTYPE), and avoids the auto-detect path
  // double-opening.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // EXPLORE path 1: open the root directory by metadata inum.  For HFS this
    // routes through hfs_dir_open_meta -> hfs_cat_traverse with record-offset
    // driven indexing, a different innermost traversal than find_highest_inum.
    {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // Bound the walk so we stay a traversal probe, not a full crawl.
        if (n > 256)
          n = 256;
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }
    }

    // EXPLORE path 2: open metadata for a spread of inums derived from the
    // fuzz input.  tsk_fs_file_open_meta -> hfs catalog record lookup ->
    // hfs_cat_get_record_offset -> hfs_cat_traverse, exercising the key-length
    // / record-offset code along yet another entry path.  The inums come from
    // the fuzzed bytes so mutation steers which catalog records get walked.
    {
      // Derive a few candidate inums from the input bytes.
      uint32_t base = (uint32_t)data[0] |
                      ((uint32_t)data[1] << 8) |
                      ((uint32_t)data[2] << 16) |
                      ((uint32_t)data[3] << 24);

      TSK_INUM_T first = fs->first_inum;
      TSK_INUM_T last = fs->last_inum;
      if (last < first)
        last = first;

      for (int k = 0; k < 8; ++k) {
        TSK_INUM_T inum;
        if (k == 0) {
          inum = fs->root_inum;
        } else {
          uint64_t span = (uint64_t)(last - first) + 1;
          inum = first + ((TSK_INUM_T)(base + (uint32_t)k * 0x9E3779B1u) % span);
        }

        TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, inum);
        if (f != nullptr) {
          // Touch attributes so the catalog's extents/record structures get
          // walked (more traversal pressure through the same code region).
          int nattr = tsk_fs_file_attr_getsize(f);
          if (nattr > 0) {
            int lim = nattr > 8 ? 8 : nattr;
            for (int a = 0; a < lim; ++a)
              (void)tsk_fs_file_attr_get_idx(f, a);
          }
          tsk_fs_file_close(f);
        }
      }
    }

    // EXPLORE path 3: path lookup routes through hfs_cat_get_record_offset ->
    // hfs_cat_traverse with a name-key comparison, the "find record with
    // largest key <= needle" branch inside the traversal.  Use a short name
    // carved from the input so the lookup actually descends index nodes.
    {
      char path[16];
      size_t pn = size - 4;
      if (pn > sizeof(path) - 2)
        pn = sizeof(path) - 2;
      path[0] = '/';
      for (size_t i = 0; i < pn; ++i) {
        unsigned char c = data[4 + i];
        // keep it printable-ish to form a plausible name component
        path[1 + i] = (c == 0 || c == '/') ? 'a' : (char)c;
      }
      path[1 + pn] = '\0';

      TSK_INUM_T result = 0;
      (void)tsk_fs_path2inum(fs, path, &result, nullptr);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}