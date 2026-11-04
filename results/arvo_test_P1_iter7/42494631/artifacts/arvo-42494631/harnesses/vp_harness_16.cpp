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

// Ensure verbosity is high enough that pcl::console::print is NOT short-circuited
// by isVerbosityLevelEnabled(), so error/warning paths actually reach vfprintf.
static bool initConsole() {
  pcl::console::setVerbosityLevel(pcl::console::L_VERBOSE);
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static bool inited = initConsole();
  (void) inited;

  if (size == 0)
    return 0;

  // --- Build a PLY container that forces the malformed-header error/warning path. ---
  //
  // Strategy for H10 (malformed-header error path -> pcl::console::print):
  //   * Start from a valid "ply\n" magic so the parser enters header parsing.
  //   * Emit a header where element counts are ZERO, so the per-vertex / face-list
  //     body callbacks never run (this steers us away from the unrelated
  //     container-overflow in vertexListPropertyContentCallback<int> which
  //     requires face list body data).
  //   * Splice the fuzz bytes into the FORMAT line and the PROPERTY lines, the
  //     two places that produce file-derived error/warning strings:
  //       - a bad format line -> "problem parsing header" error path
  //       - an unhandled/malformed property -> parse_scalar_property_definition's
  //         warning_callback_ -> PCL_WARN -> pcl::console::print
  //
  // The fuzz bytes are passed through verbatim into these fields (no re-encoding),
  // so the recorded PoC remains a meaningful seed: it too begins with "ply\n"
  // followed by a (corrupted) format line.

  // Carve one control byte to pick which malformed shape we build; the rest of
  // the bytes become the payload spliced into the header fields.
  const uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  // Keep payload bounded so the harness stays fast.
  if (payload_len > 512)
    payload_len = 512;

  std::string ply;
  ply.reserve(payload_len + 256);
  ply.append("ply\n");

  // Build the format line. In half the modes, let the fuzzer own the raw
  // format token (bytes may contain printf metacharacters like %s/%n), which is
  // exactly what H10 probes if a file-derived string reaches print as a format.
  switch (mode & 0x03) {
    case 0: {
      // Corrupted / fuzzer-controlled format line -> likely "problem parsing header".
      ply.append("format ");
      ply.append(reinterpret_cast<const char *>(payload), payload_len);
      ply.append("\n");
      break;
    }
    case 1: {
      // Valid ascii format, but fuzzer-controlled property/element lines below.
      ply.append("format ascii 1.0\n");
      // A comment line carrying raw fuzz bytes (file-derived, printed on some paths).
      ply.append("comment ");
      ply.append(reinterpret_cast<const char *>(payload), payload_len);
      ply.append("\n");
      ply.append("element vertex 0\n");
      // Unhandled-type property: drives parse_scalar_property_definition's
      // warning path, which formats a file-derived message into PCL_WARN.
      ply.append("property ");
      ply.append(reinterpret_cast<const char *>(payload), payload_len);
      ply.append(" badprop\n");
      break;
    }
    case 2: {
      // binary_little_endian with ZERO counts: header parses, no body.
      ply.append("format binary_little_endian 1.0\n");
      ply.append("element vertex 0\n");
      // Property name carries raw fuzz bytes -> unhandled-property warning string.
      ply.append("property float ");
      ply.append(reinterpret_cast<const char *>(payload), payload_len);
      ply.append("\n");
      break;
    }
    default: {
      // Malformed element line -> header parse error.
      ply.append("format ascii 1.0\n");
      ply.append("element ");
      ply.append(reinterpret_cast<const char *>(payload), payload_len);
      ply.append(" 0\n");
      break;
    }
  }

  ply.append("end_header\n");

  // Strip embedded NULs are fine for a file; PLY lines are text-ish but the
  // reader reads line by line. We write the whole thing as-is.

  // Write to a temp file; the reader API consumes a filename. Keep teardown
  // tight and never leave the file around.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/ply_h10_fuzz.%d", (int) getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  if (!ply.empty())
    std::fwrite(ply.data(), 1, ply.size(), fp);
  std::fclose(fp);

  // --- Drive the region through multiple public entry points so this harness
  //     opens routes the accepted set did not take. ---

  {
    // Route 1: readHeader directly. This is the exact frame the crash report
    // names (io/src/ply_io.cpp:561) and it is the function that emits the
    // "problem parsing header!" error via PCL_ERROR -> pcl::console::print.
    // No accepted harness calls readHeader directly.
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    reader.readHeader(std::string(filename), cloud, origin, orientation,
                      ply_version, data_type, data_idx, 0);
  }

  {
    // Route 2: full read(). Exercises the complete parse() -> ply_parser::parse()
    // chain including any warning/error reporting for the malformed header, so
    // on a fixed build the fuzzer can explore the error-formatting paths further.
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud;
    reader.read(std::string(filename), cloud);
  }

  std::unlink(filename);
  return 0;
}