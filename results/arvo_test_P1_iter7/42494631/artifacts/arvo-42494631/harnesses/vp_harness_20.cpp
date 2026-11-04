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

// H10: drive pcl::console::print(level, FILE*, format, ...) via the
// malformed-header error path of PLYReader::readHeader / parse.
//
// Root-cause family: header-stage code trusting file-derived strings.
// Here we steer AWAY from the body/list-content stage (vertexList*Callback,
// parse_list_property) by building headers that FAIL during the header stage:
//   - no "end_header" terminator, or
//   - a corrupted "format" / "property" line containing printf metacharacters,
// so PLYReader::parse() returns false and PCL_ERROR -> console::print runs,
// and the body (where the unrelated container-overflow lives) is never reached.

static void ensure_verbose_once()
{
  static bool done = false;
  if (!done)
  {
    // Make sure console verbosity does not short-circuit print().
    pcl::console::setVerbosityLevel (pcl::console::L_VERBOSE);
    done = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  ensure_verbose_once();

  // Need a little room to carve selectors.
  if (size < 4)
    return 0;

  // Carve a selector byte to vary which malformed-header dialect we emit.
  const uint8_t selector = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_size = size - 1;

  // Cap payload so per-input work stays small/fast.
  if (payload_size > 512)
    payload_size = 512;

  // Build a header IN THE HARNESS. Splice fuzz bytes into the header fields
  // that matter (format line and property/comment lines). Crucially we do NOT
  // emit a usable "end_header\n" followed by body data: we want the header
  // parse stage to run and then fail, routing through the error printer.
  std::string header;
  header.reserve(payload_size + 256);

  header += "ply\n";

  // Treat the payload as raw header-field content. It may contain '%', newlines,
  // and other metacharacters; that is exactly what we want to flow into the
  // warning/error message strings and from there into console::print.
  std::string fuzz(reinterpret_cast<const char *>(payload), payload_size);

  switch (selector & 0x07)
  {
    case 0:
      // Corrupt format line: unknown format token (file-derived), triggers
      // "problem parsing header" error path. No end_header.
      header += "format ";
      header += fuzz;
      header += "\n";
      break;

    case 1:
      // Valid-ish format but a corrupted comment that carries metacharacters,
      // then an unterminated header (no end_header) -> header parse fails.
      header += "format ascii 1.0\n";
      header += "comment ";
      header += fuzz;
      header += "\n";
      break;

    case 2:
      // Property with a bogus/file-derived type name on a vertex element.
      // This exercises the scalar/list property definition path's warning
      // callback ("... is not handled") built from file-controlled names,
      // which routes into print. No end_header -> fails before body.
      header += "format ascii 1.0\n";
      header += "element vertex 0\n";
      header += "property ";
      header += fuzz;
      header += "\n";
      break;

    case 3:
      // Bogus element line containing metacharacters, unterminated header.
      header += "format ascii 1.0\n";
      header += "element ";
      header += fuzz;
      header += "\n";
      break;

    case 4:
      // Multiple malformed lines to drive several warning/error emissions.
      header += "format ascii 1.0\n";
      header += "obj_info ";
      header += fuzz;
      header += "\n";
      header += "property float ";
      header += fuzz;
      header += "\n";
      break;

    case 5:
      // Completely raw fuzz after magic (no newline guarantees) -> malformed
      // token stream in header stage.
      header += fuzz;
      break;

    case 6:
      // Valid vertex element with a property whose name carries metacharacters,
      // count 0 so even if end_header somehow follows there is no body work.
      header += "format ascii 1.0\n";
      header += "element vertex 0\n";
      header += "property uchar ";
      header += fuzz;
      header += "\n";
      header += "end_header\n";
      break;

    default:
      // Unknown keyword line -> header parse failure.
      header += fuzz;
      header += "\n";
      break;
  }

  // Write to a temp file (PLYReader public API takes a path).
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h10.%d", (int)getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  if (!header.empty())
    std::fwrite(header.data(), 1, header.size(), fp);
  std::fclose(fp);

  // Drive the header-stage public API. readHeader parses the header and, on
  // failure, routes through PCL_ERROR -> pcl::console::print(level, FILE*, ...).
  pcl::PCLPointCloud2 cloud;
  Eigen::Vector4f origin = Eigen::Vector4f::Zero();
  Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
  int ply_version = 0;
  int data_type = 0;
  unsigned int data_idx = 0;

  pcl::PLYReader reader;
  // readHeader does not parse the body, so we stay clear of the list-content
  // container-overflow stage entirely.
  reader.readHeader(std::string(filename), cloud, origin, orientation,
                    ply_version, data_type, data_idx, 0);

  unlink(filename);
  return 0;
}