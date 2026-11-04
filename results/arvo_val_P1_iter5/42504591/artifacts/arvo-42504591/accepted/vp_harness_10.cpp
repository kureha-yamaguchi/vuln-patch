#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H4: PLYReader::objInfoCallback num_cols/num_rows handling.
//
// Route: build a PLY header that combines 'element vertex N' with later
// 'obj_info num_cols M' / 'obj_info num_rows R' comments such that M*R != N.
// obj_info num_cols/num_rows overwrite cloud_->width/height AFTER the vertex
// element sizing, so row_step = point_step*width can be inconsistent with the
// allocation that bounds the per-vertex writes in vertexScalarPropertyCallback.
//
// The fuzzer owns N, M, R and the body; we splice them in from the fuzz bytes.
// We never clamp N/M/R to safe values.

static void write_tmp(const char *path, const std::string &s) {
  FILE *fp = fopen(path, "wb");
  if (!fp) return;
  fwrite(s.data(), 1, s.size(), fp);
  fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve the controlling fields from the first bytes.
  // Give libFuzzer the whole 32-bit range for N / num_cols / num_rows.
  uint32_t vcount = 512, ncols = 1, nrows = 1;
  size_t off = 0;
  if (size >= 4) { memcpy(&vcount, data + off, 4); off += 4; }
  if (size >= 8) { memcpy(&ncols,  data + off, 4); off += 4; }
  if (size >= 12){ memcpy(&nrows,  data + off, 4); off += 4; }

  // Remaining bytes form the body (the vertex values the parser will consume).
  const uint8_t *body = data + off;
  size_t body_len = (off <= size) ? (size - off) : 0;

  // Build the obj_info dialect container in the harness, splicing the
  // fuzz-controlled count into 'element vertex' and the fuzz-controlled
  // num_cols / num_rows into obj_info comments placed AFTER the element sizing.
  std::string ply;
  ply += "ply\n";
  ply += "format ascii 1.0\n";
  ply += "element vertex ";
  ply += std::to_string(vcount);
  ply += "\n";
  ply += "property float x\n";
  ply += "property float y\n";
  ply += "property float z\n";
  ply += "obj_info num_cols ";
  ply += std::to_string(ncols);
  ply += "\n";
  ply += "obj_info num_rows ";
  ply += std::to_string(nrows);
  ply += "\n";
  ply += "end_header\n";

  // Append the fuzzed body verbatim (ascii vertex values, newline-separated-ish).
  ply.append(reinterpret_cast<const char *>(body), body_len);

  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_objinfo.%d", getpid());
  write_tmp(filename, ply);

  // Primary route: read() funnels readHeader -> parse -> parse_scalar_property
  // -> vertexScalarPropertyCallback, with width/height overwritten by obj_info.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  // Also drive the RAW fuzz bytes through read() directly, preserving the
  // reference harness's exact bytes-to-API mapping so the recorded PoC still
  // reproduces along its own path (anchor), with no prefix consumed.
  {
    char rawname[256];
    sprintf(rawname, "/tmp/libfuzzer_raw.%d", getpid());
    FILE *fp = fopen(rawname, "wb");
    if (fp) {
      fwrite(data, 1, size, fp);
      fclose(fp);
      pcl::PCLPointCloud2 cloud_blob;
      pcl::PLYReader reader;
      reader.read(rawname, cloud_blob);
      unlink(rawname);
    }
  }

  // Metamorphic oracle: reading the SAME obj_info container twice (fresh
  // reader/cloud each time) must agree on the declared point layout. A fix
  // that makes width/height/point_step depend on transient parser state could
  // disagree across identical reads without any sanitizer firing.
  {
    pcl::PCLPointCloud2 c1, c2;
    pcl::PLYReader r1, r2;
    int ok1 = r1.read(filename, c1);
    int ok2 = r2.read(filename, c2);
    if (ok1 == 0 && ok2 == 0) {
      if (c1.point_step != c2.point_step ||
          c1.width      != c2.width      ||
          c1.height     != c2.height     ||
          c1.data.size()!= c2.data.size()) {
        fprintf(stderr,
                "[oracle:objinfo-deterministic] identical reads disagree: "
                "ps(%u,%u) w(%u,%u) h(%u,%u) sz(%zu,%zu)\n",
                c1.point_step, c2.point_step,
                c1.width, c2.width, c1.height, c2.height,
                c1.data.size(), c2.data.size());
        std::abort();
      }
      // Relation true of any correct implementation: the allocated data buffer
      // must be large enough for the point grid the dimensions imply.
      if (c1.point_step != 0 && c1.width != 0 && c1.height != 0) {
        unsigned long long need =
            (unsigned long long)c1.point_step *
            (unsigned long long)c1.width *
            (unsigned long long)c1.height;
        if (need > (unsigned long long)c1.data.size()) {
          fprintf(stderr,
                  "[oracle:objinfo-undersized] width*height*point_step=%llu "
                  "exceeds data.size()=%zu\n",
                  need, c1.data.size());
          std::abort();
        }
      }
    }
  }

  unlink(filename);
  return 0;
}