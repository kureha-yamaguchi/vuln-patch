#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

// H8: pcl::io::loadPLYFile<pcl::PointXYZ> -> PLYReader::read<PointT>
//
// Route: write a temp file and call the TEMPLATED loadPLYFile entry point,
// which runs the PCLPointCloud2 read (triggering the range_grid remap) AND
// THEN fromPCLPointCloud2, which trusts width*height (from obj_info
// num_cols/num_rows) against the data vector produced by the remap.
//
// We prepend fuzzer-owned "obj_info num_cols C" / "obj_info num_rows R"
// lines in front of the PoC-shaped header. C and R are carved directly from
// the fuzz bytes and given the full integer range so the conversion sees a
// width*height that disagrees with the actual data size.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve the two controlling fields (num_cols, num_rows) from the head of
  // the input. These select how fromPCLPointCloud2 interprets the remapped
  // data buffer. Leave the rest as the raw PLY payload so the recorded PoC
  // still drives the parser into the range_grid branch.
  uint32_t ncols = 0, nrows = 0;
  size_t off = 0;
  if (size >= 8) {
    memcpy(&ncols, data, 4);
    memcpy(&nrows, data + 4, 4);
    off = 8;
  }

  const uint8_t *payload = data + off;
  size_t payload_size = size - off;

  // Build the container: inject obj_info lines carrying the fuzzer-chosen
  // dimensions, then splice the raw fuzz payload (which carries the PLY
  // header + element declarations + range_grid data) verbatim.
  //
  // The injected lines go after the magic/version lines if present; to keep
  // things simple and robust we prepend a self-consistent header prefix and
  // then append the payload. PLY tolerates comment/obj_info lines anywhere
  // in the header, and the payload itself begins with "ply" in the seed, so
  // we emit our obj_info as comments-style obj_info that the reader scans.
  //
  // Simplest reliable approach: write payload first, but we need obj_info
  // to be in the header. Instead, we construct a fresh minimal header shell
  // only when the payload does not already start with "ply"; otherwise we
  // leave the payload intact (so the PoC maps 1:1) and additionally write a
  // second variant file that embeds our obj_info. To keep per-input work
  // small we just write the payload verbatim but with the obj_info lines
  // inserted right after the first newline following "ply".

  std::string buf;
  buf.reserve(payload_size + 64);

  // Convert dimensions to text.
  char dimline[128];
  int dl = snprintf(dimline, sizeof(dimline),
                    "obj_info num_cols %u\nobj_info num_rows %u\n",
                    (unsigned)ncols, (unsigned)nrows);
  if (dl < 0) dl = 0;

  // Find where to splice: after the "ply\n" magic line in the payload if it
  // exists, so the obj_info sits legally inside the header. Otherwise splice
  // at the very front.
  size_t splice = 0;
  if (payload_size >= 4 &&
      payload[0] == 'p' && payload[1] == 'l' && payload[2] == 'y') {
    // advance past first newline
    size_t i = 3;
    while (i < payload_size && payload[i] != '\n') ++i;
    if (i < payload_size) ++i; // include the newline
    splice = i;
  }

  buf.append(reinterpret_cast<const char *>(payload), splice);
  buf.append(dimline, dimline + dl);
  buf.append(reinterpret_cast<const char *>(payload + splice),
             payload_size - splice);

  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h8.%d", (int)getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  if (!buf.empty())
    fwrite(buf.data(), 1, buf.size(), fp);
  fclose(fp);

  // Drive the TEMPLATED public entry point. This is the route not exercised
  // by the reference harness (which calls PLYReader::read on PCLPointCloud2
  // directly). loadPLYFile<PointXYZ> runs the same range_grid remap and then
  // fromPCLPointCloud2, which trusts width*height vs the remapped data size.
  pcl::PointCloud<pcl::PointXYZ> cloud;
  pcl::io::loadPLYFile(std::string(filename), cloud);

  unlink(filename);
  return 0;
}