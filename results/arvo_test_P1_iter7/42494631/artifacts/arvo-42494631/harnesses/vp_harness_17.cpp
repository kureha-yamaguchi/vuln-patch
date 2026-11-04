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
#include <pcl/console/print.h>

// H10: drive PLYReader::readHeader down the malformed-header error path
// (bad 'format' line, unknown 'property' type) so the parser routes
// file-controlled, printf-metacharacter-bearing text into the PCL_ERROR /
// PCL_WARN -> pcl::console::print(...) machinery, with verbosity enabled so
// print() is not short-circuited.
//
// The route in is readHeader() (a public entry point that the reference
// harness's reader.read() does NOT call directly for header-only inspection),
// and we additionally call it with verbosity turned up to L_VERBOSE so error
// paths that are normally silent become live.

static void init_once()
{
  static bool done = false;
  if (!done)
  {
    done = true;
    // Enable all verbosity so pcl::console::print is not short-circuited
    // on the malformed-header error/warning paths.
    pcl::console::setVerbosityLevel (pcl::console::L_VERBOSE);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  init_once();

  // Build a PLY-dialect container in the harness: fixed magic line plus a
  // corrupted format / property region spliced from the fuzz bytes, so the
  // library starts inside the right dialect and the fuzzer mutates the fields
  // that matter (format token, type tokens, property/element names that end
  // up in warning/error messages).
  //
  // We intentionally keep the body minimal (element counts of 0) so we stay
  // in the header-parsing error path and do NOT drive the face/list content
  // callback stage (the unrelated container-overflow bug).
  std::string ply;
  ply.reserve(size + 64);
  ply += "ply\n";

  // Splice the fuzz bytes directly as the remainder of the header text.
  // No re-encoding: raw bytes (which is how the PoC seed is shaped).
  if (size)
    ply.append(reinterpret_cast<const char*>(data), size);

  // Ensure an element with zero vertices so any accepted header does not
  // proceed into per-vertex/list body parsing. We append this AFTER the fuzz
  // bytes; it only takes effect if the fuzzed text did not already define
  // conflicting state, and keeps us in the header region.
  ply += "\nelement vertex 0\nend_header\n";

  // Write to a temp file: PLYReader's public API is file-based.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_hdr.%d", (int)getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(ply.data(), 1, ply.size(), fp);
  std::fclose(fp);

  pcl::PLYReader reader;
  pcl::PCLPointCloud2 cloud;
  Eigen::Vector4f origin = Eigen::Vector4f::Zero();
  Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
  int ply_version = 0;
  int data_type = 0;
  unsigned int data_idx = 0;

  // NEW ROUTE: call readHeader directly (header-only parse). This exercises
  // the malformed-header error/warning paths that feed pcl::console::print,
  // which reader.read() alone does not isolate.
  reader.readHeader (filename, cloud, origin, orientation,
                     ply_version, data_type, data_idx, 0);

  unlink(filename);
  return 0;
}