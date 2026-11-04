// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// ROOT CAUSE (as read off the crash report):
//   hfs_cat_traverse() allocates a node buffer of size
//     nodesize = tsk_getu16(endian, hfs->catalog_header.nodesize)
//   (tsk_malloc at hfs.c:731) and then walks records inside that buffer by
//   reading 16-bit record offsets stored at the END of the node:
//       rec_off = tsk_getu16(endian, &node[nodesize - (rec+1)*2]);
//   and dereferences key/record data at node+rec_off.  The sanity check
//   `if (rec_off > nodesize)` is OFF-BY-ONE (allows rec_off == nodesize) and,
//   more importantly, does not bound the key length that is subsequently read
//   from node+rec_off.  So any catalog B-tree node whose record offsets /
//   key lengths point past the allocated nodesize overflows the heap buffer
//   on READ.  The crash innermost frame is the READ at hfs.c:839.
//
// The original PoC reached this through:
//   tsk_fs_open_img -> ... -> hfs_open -> hfs_find_highest_inum ->
//   hfs_cat_traverse  (index-node / leaf-node walk).
//
// This harness ANCHORS on exactly the reference harness's bytes->API mapping
// (mem_open(data,size) + tsk_fs_open_img at offset 0), so the recorded PoC
// stays a valid seed.  It then EXPLORES around the anchor by driving the
// SAME opened HFS state through additional catalog-B-tree-exercising call
// paths that the reference target (fls only) does not take:
//
//   * hfs_find_highest_inum via hfs_open is already on the anchor path, but
//     we additionally force catalog traversal from a DIFFERENT entry: by
//     opening directories / walking metadata, which reaches
//     hfs_dir_open_meta -> hfs_cat_traverse and hfs_cat_get_record_offset
//     -> hfs_cat_traverse along paths the fls-only harness never drives with
//     arbitrary inums.
//
//   * We additionally retry autodetect (TSK_FS_TYPE_DETECT) which forces the
//     HFS opener among all openers, a different call order into
//     tsk_fs_open_img_decrypt's opener table.
//
// We keep the primary call EXACTLY as the reference harness so the PoC
// triggers, then diverge.

#include <stddef.h>
#include <stdint.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Walk a directory tree reachable from a_fs, bounded, driving catalog
// B-tree traversal (hfs_dir_open_meta -> hfs_cat_traverse) and metadata
// reads for arbitrary inums.  This exercises the same node-buffer-walking
// code as the crash frame but via the directory entry path rather than the
// highest-inum scan.
static void exercise_dirs(TSK_FS_INFO *fs, TSK_INUM_T start_inum,
                          int depth) {
  if (fs == nullptr || depth <= 0)
    return;

  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, start_inum);
  if (dir == nullptr) {
    tsk_error_reset();
    return;
  }

  size_t n = tsk_fs_dir_getsize(dir);
  // Bound how many entries we process so we don't blow the time budget.
  if (n > 256)
    n = 256;

  for (size_t i = 0; i < n; ++i) {
    TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
    if (file == nullptr) {
      tsk_error_reset();
      continue;
    }

    // Touch attribute metadata (drives attribute/catalog record reads).
    if (file->meta != nullptr) {
      int natt = tsk_fs_file_attr_getsize(file);
      for (int a = 0; a < natt && a < 8; ++a) {
        const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(file, a);
        (void)attr;
      }

      // Recurse into subdirectories: another path that re-enters
      // hfs_cat_traverse through hfs_dir_open_meta with a fresh inum.
      if (file->meta->type == TSK_FS_META_TYPE_DIR &&
          file->name != nullptr &&
          file->meta->addr != start_inum) {
        exercise_dirs(fs, file->meta->addr, depth - 1);
      }
    }

    tsk_fs_file_close(file);
  }

  tsk_fs_dir_close(dir);
}

// Drive a single opened filesystem through several catalog-touching paths.
static void drive_fs(TSK_FS_INFO *fs, const uint8_t *data, size_t size) {
  if (fs == nullptr)
    return;

  // 1) Anchor behaviour: full recursive fls (same as reference harness).
  //    This is what the original PoC drove after open; keep it so mutated
  //    inputs still reach the same code.
  tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
             TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

  // 2) Explore: directly open metadata for the root and a few
  //    fuzzer-chosen inums.  tsk_fs_file_open_meta / tsk_fs_dir_open_meta
  //    route into hfs_cat_get_record_offset -> hfs_cat_traverse with
  //    caller-controlled CNIDs, a different entry into the node-walking
  //    code than hfs_find_highest_inum.
  exercise_dirs(fs, fs->root_inum, 4);

  // Pick a handful of inums out of the input bytes and try to open them as
  // metadata.  Corrupt catalog nodes make these traversals re-walk the same
  // malloc'd node buffer; an out-of-bounds record offset / key length is the
  // sibling of the reported overflow.
  size_t off = 0;
  for (int k = 0; k < 6 && off + 8 <= size; ++k, off += 8) {
    uint64_t raw;
    memcpy(&raw, data + off, sizeof(raw));
    TSK_INUM_T inum = (TSK_INUM_T)raw;

    // Keep the inum within the reported valid range so we actually reach
    // the catalog lookup rather than being rejected early.
    if (fs->last_inum >= fs->first_inum) {
      TSK_INUM_T span = fs->last_inum - fs->first_inum + 1;
      if (span != 0)
        inum = fs->first_inum + (inum % span);
    }

    TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, inum);
    if (file != nullptr) {
      // Oracle: a successfully opened meta must report the inum it was
      // asked for.  Any correct catalog lookup returns matching addr.
      if (file->meta != nullptr && file->meta->addr != inum) {
        fprintf(stderr,
                "[oracle:hfs_meta_addr_mismatch] requested inum %"
                PRIuINUM " but got %" PRIuINUM "\n",
                inum, file->meta->addr);
        std::abort();
      }
      tsk_fs_file_close(file);
    } else {
      tsk_error_reset();
    }

    // Also try directory open on the same inum: hfs_dir_open_meta path.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
    if (dir != nullptr) {
      size_t dn = tsk_fs_dir_getsize(dir);
      if (dn > 64)
        dn = 64;
      for (size_t i = 0; i < dn; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
        else
          tsk_error_reset();
      }
      tsk_fs_dir_close(dir);
    } else {
      tsk_error_reset();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---- Anchor: identical bytes->image mapping to the reference harness.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Primary path: force the HFS opener exactly as the PoC expects.
  // hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse  (the crash path).
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs != nullptr) {
    drive_fs(fs, data, size);
    fs->close(fs);
  } else {
    tsk_error_reset();
  }

  // ---- Explore: a different call ORDER / entry into the same opener table.
  // Autodetect runs every opener (including hfs_open) in sequence, a
  // distinct path through tsk_fs_open_img_decrypt's FS_OPENERS loop; it can
  // re-trigger hfs_cat_traverse for HFS-looking-but-not-quite images that the
  // explicit-type open rejects earlier.
  TSK_FS_INFO *fs_auto = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs_auto != nullptr) {
    // Only exercise catalog traversal here if it actually came up HFS; for
    // other FS types the directory walk is still a valid (if unrelated) run.
    tsk_fs_fls(fs_auto, TSK_FS_FLS_FULL, fs_auto->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    fs_auto->close(fs_auto);
  } else {
    tsk_error_reset();
  }

  // ---- Explore: a non-zero offset open.  hfs_open with a shifted base
  // re-computes catalog_header.nodesize from a different region of the same
  // image, feeding hfs_cat_traverse a nodesize derived from attacker bytes at
  // a different location -- same root cause (unvalidated nodesize vs record
  // offsets), different trigger bytes.
  if (size > 1024) {
    TSK_OFF_T alt_off = (TSK_OFF_T)(data[0]) * 512;
    TSK_FS_INFO *fs_off =
        tsk_fs_open_img(img, alt_off, TSK_FS_TYPE_HFS_DETECT);
    if (fs_off != nullptr) {
      tsk_fs_fls(fs_off, TSK_FS_FLS_FULL, fs_off->root_inum,
                 TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
      fs_off->close(fs_off);
    } else {
      tsk_error_reset();
    }
  }

  img->close(img);
  return 0;
}