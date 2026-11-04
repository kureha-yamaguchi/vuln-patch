#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>   // unlink, getpid

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/console/print.h>

// H10: pcl::console::print(level, FILE*, format, ...) via the malformed-header
// error path. We construct a PLY header that is deliberately broken (bad format
// line, unknown types, printf metacharacters carved from the fuzz bytes) so that
// pcl::io::ply::ply_parser::parse() FAILS during the HEADER stage. On failure,
// PLYReader::readHeader emits PCL_ERROR("[pcl::PLYReader::read] problem parsing
// header!\n") which routes through pcl::console::print. By keeping the input a
// header-only, malformed document we steer execution AWAY from the unrelated
// body/list-content container-overflow (vertexListPropertyContentCallback) and
// into the header error-reporting region this harness is assigned.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Initialise verbosity once so pcl::console::print is not short-circuited by
  // isVerbosityLevelEnabled() (which would skip the vfprintf entirely).
  static bool inited = false;
  if (!inited) {
    pcl::console::setVerbosityLevel(pcl::console::L_VERBOSE);
    inited = true;
  }

  if (size < 1)
    return 0;

  // Carve a single control byte that selects which malformed-header variant we
  // emit. Give the fuzzer the whole byte range; do not clamp.
  const uint8_t sel = data[0];
  const uint8_t *payload = data + 1;
  const size_t payload_size = size - 1;

  // Build a PLY document in memory. It always starts with the magic so the
  // library enters the PLY parser, but the FORMAT / PROPERTY / COMMENT lines are
  // corrupted (and seeded with printf metacharacters) so the HEADER stage fails
  // before any body/list content is ever parsed.
  std::string doc;
  doc.reserve(size + 64);
  doc += "ply\n";

  switch (sel & 0x7) {
    case 0:
      // Bad format token -> header parse fails early.
      doc += "format ";
      break;
    case 1:
      // Unknown format name.
      doc += "format bogus_format 1.0\n";
      break;
    case 2:
      // Valid-looking format but corrupted property type (unknown scalar type),
      // plus a comment carrying file-controlled text.
      doc += "format ascii 1.0\n";
      doc += "comment ";
      // fuzz text (may include %s %n %x etc.) goes into the comment line
      {
        std::string line(reinterpret_cast<const char *>(payload), payload_size);
        for (char &c : line) if (c == '\n' || c == '\r') c = ' ';
        doc += line;
      }
      doc += "\n";
      doc += "element vertex 1\n";
      doc += "property notatype x\n"; // unknown scalar type -> header error
      break;
    case 3:
      // property line with file-controlled name (printf metachars) and bad type.
      doc += "format ascii 1.0\n";
      doc += "element vertex 1\n";
      doc += "property ";
      {
        std::string line(reinterpret_cast<const char *>(payload), payload_size);
        for (char &c : line) if (c == '\n' || c == '\r') c = ' ';
        doc += line;
      }
      // intentionally leave the property line malformed (no proper type/name
      // pairing) so the header parser reports an error.
      doc += "\n";
      break;
    case 4:
      // element line corrupted.
      doc += "format ascii 1.0\n";
      doc += "element ";
      {
        std::string line(reinterpret_cast<const char *>(payload), payload_size);
        for (char &c : line) if (c == '\n' || c == '\r') c = ' ';
        doc += line;
      }
      doc += "\n";
      break;
    case 5:
      // No format line at all after magic -> immediate header failure.
      doc += "comment ";
      {
        std::string line(reinterpret_cast<const char *>(payload), payload_size);
        for (char &c : line) if (c == '\n' || c == '\r') c = ' ';
        doc += line;
      }
      doc += "\n";
      break;
    case 6:
      // obj_info / comment line with fuzz text then a truncated header (no
      // end_header) so parse aborts in the header stage.
      doc += "format binary_little_endian 1.0\n";
      doc += "obj_info ";
      {
        std::string line(reinterpret_cast<const char *>(payload), payload_size);
        for (char &c : line) if (c == '\n' || c == '\r') c = ' ';
        doc += line;
      }
      doc += "\n";
      // deliberately no "end_header" -> header parse fails at EOF
      break;
    default:
      // Garbled format argument spliced straight from fuzz bytes.
      doc += "format ";
      {
        std::string line(reinterpret_cast<const char *>(payload), payload_size);
        for (char &c : line) if (c == '\n' || c == '\r') c = ' ';
        doc += line;
      }
      doc += "\n";
      break;
  }

  // IMPORTANT: we never append a valid "end_header\n" followed by body list
  // content. The malformed header guarantees ply_parser::parse() returns false
  // in the header stage, so readHeader takes the PCL_ERROR -> console::print
  // path and we never enter the unrelated list-content body parser.

  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h10.%d", (int)getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(doc.data(), 1, doc.size(), fp);
  std::fclose(fp);

  // Drive the header-only route explicitly: readHeader (not full read) so we
  // exercise the header parse + error-reporting region without invoking the
  // body/content callbacks.
  pcl::PCLPointCloud2 cloud;
  Eigen::Vector4f origin;
  Eigen::Quaternionf orientation;
  int ply_version = 0;
  int data_type = 0;
  unsigned int data_idx = 0;

  pcl::PLYReader reader;
  reader.readHeader(filename, cloud, origin, orientation,
                    ply_version, data_type, data_idx, 0);

  unlink(filename);
  return 0;
}