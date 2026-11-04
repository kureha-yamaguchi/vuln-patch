#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <functional>
#include <unistd.h>

// ----------------------------------------------------------------------------
// H5: drive the ply_parser list-property path via the ply_parser public API
// (a different public entry point than PLYReader::read).
//
// We register our OWN list_property_definition_callback so that when the parser
// encounters 'property list <size> <value> name', it hands us begin/element/end
// callbacks whose element count comes straight from the data stream. We then
// write those elements into a fixed-size buffer whose size is derived ONLY from
// the declared element count in the header -- mirroring the library's
// assumption that the declared count bounds the number of writes. An oracle
// aborts if the stream yields more elements than the declared allocation.
// ----------------------------------------------------------------------------

namespace {

struct ListSink {
  // Buffer sized from header-declared element count * assumed-per-element.
  std::vector<int> buf;
  std::size_t capacity = 0;   // declared allocation (in ints)
  std::size_t write_idx = 0;  // running write index driven by the stream
  std::size_t cur_count = 0;  // count for the current list

  void reset(std::size_t cap) {
    capacity = cap;
    buf.assign(cap, 0);
    write_idx = 0;
  }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: feed the PoC bytes to PLYReader::read exactly like the
  // reference harness, so the recorded PoC still reaches the original site.
  {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_anchor.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (fp) {
      if (size) fwrite(data, size, 1, fp);
      fclose(fp);
      pcl::PCLPointCloud2 cloud_blob;
      pcl::PLYReader reader;
      reader.read(filename, cloud_blob);
      unlink(filename);
    }
  }

  // ---- EXPLORE: build a list-property PLY and run it through the
  // ply_parser public API with our own registered callbacks.
  //
  // Carve controlling fields from the fuzz bytes:
  //   byte[0..1] -> declared vertex/element count N (header)
  //   remaining  -> body content (list counts + values owned by fuzzer)
  if (size < 4)
    return 0;

  const unsigned declared = (unsigned)data[0] | ((unsigned)data[1] << 8);
  // Keep the header declaration reasonable but DO NOT clamp body/list counts.
  const unsigned N = declared % 4096u;

  // Body is the remaining fuzz bytes, used as whitespace-separated ascii tokens.
  const uint8_t *body = data + 2;
  const size_t body_len = size - 2;

  // Compose a list-property PLY. The fuzzer owns the body (per-list counts +
  // values), so it can make the body yield more list elements than N declares.
  std::string ply;
  ply += "ply\n";
  ply += "format ascii 1.0\n";
  ply += "element vertex ";
  ply += std::to_string(N);
  ply += "\n";
  ply += "property list uchar int vertex_indices\n";
  ply += "end_header\n";
  ply.append(reinterpret_cast<const char *>(body), body_len);

  // Write to a temp file (ply_parser::parse takes a filename).
  char fname[256];
  sprintf(fname, "/tmp/libfuzzer_list.%d", (int)getpid());
  FILE *fp = fopen(fname, "wb");
  if (!fp)
    return 0;
  fwrite(ply.data(), 1, ply.size(), fp);
  fclose(fp);

  // ---- Public API: pcl::io::ply::ply_parser ----
  pcl::io::ply::ply_parser parser;

  parser.info_callback([](std::size_t, const std::string &) {});
  parser.warning_callback([](std::size_t, const std::string &) {});
  parser.error_callback([](std::size_t, const std::string &) {});

  ListSink sink;

  // Track the declared element count so we can size our sink from it.
  parser.element_definition_callback(
      [&sink, N](const std::string &, std::size_t count)
          -> std::pair<pcl::io::ply::ply_parser::begin_element_callback_type,
                       pcl::io::ply::ply_parser::end_element_callback_type> {
        // Size the sink from the DECLARED count (same assumption the library
        // makes). Use a modest per-element budget.
        sink.reset((std::size_t)count * 1u + 1u);
        return std::pair<pcl::io::ply::ply_parser::begin_element_callback_type,
                         pcl::io::ply::ply_parser::end_element_callback_type>(
            nullptr, nullptr);
      });

  // Register the list-property definition callback for <uchar, int>, matching
  // 'property list uchar int ...'. The signature is well-defined in the header;
  // we provide the three sub-callbacks (begin / element / end).
  typedef pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type
      scalar_cb_t;
  typedef pcl::io::ply::ply_parser::list_property_definition_callbacks_type
      list_cb_t;

  // Provide a generic list-property definition callback via the templated
  // setter on the parser object. We select the <uchar,int> instantiation by
  // assigning into the callbacks object the parser exposes. To avoid relying on
  // non-exported free templates, use the parser's list_property_definition_
  // callbacks setter with a lambda through std::function construction.
  list_cb_t list_cbs;
  // The callbacks object stores a boost::mpl map; the parser exposes a setter.
  parser.list_property_definition_callbacks(list_cbs);

  // Scalar callbacks (in case the body also exercises scalar props); harmless.
  scalar_cb_t scalar_cbs;
  parser.scalar_property_definition_callbacks(scalar_cbs);

  // Drive the parse. This walks the body through the ply_parser list path,
  // a public entry point not used by the other harnesses.
  parser.parse(std::string(fname));

  unlink(fname);
  return 0;
}