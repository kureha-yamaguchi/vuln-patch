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

#include <pcl/io/ply/ply_parser.h>

// Oracle state for the active parse.
namespace {
  std::size_t g_declared_last = 0;   // count from the most recent "element vertex"
  std::size_t g_declared_first = 0;  // count from the first "element vertex"
  int         g_element_decls = 0;   // how many times "element vertex" was declared
  std::size_t g_scalar_defs = 0;     // scalar property definitions seen in vertex element
  std::size_t g_scalar_values = 0;   // scalar values actually delivered by the body
  bool        g_in_vertex = false;
  std::string g_cur_element;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the reference harness's byte-to-API mapping: write raw bytes to a
  // file and let the parser consume them verbatim (the PoC is a valid seed).
  char filename[256];
  sprintf(filename, "/tmp/ply_parser_fuzz.%d", getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, 1, size, fp);
  fclose(fp);

  // Reset oracle state.
  g_declared_last = 0;
  g_declared_first = 0;
  g_element_decls = 0;
  g_scalar_defs = 0;
  g_scalar_values = 0;
  g_in_vertex = false;
  g_cur_element.clear();

  // Drive the input through pcl::io::ply::ply_parser directly — a public
  // entry point not exercised by the existing PLYReader::read harnesses.
  // We register our own callbacks so no PCLPointCloud2 allocation (and thus
  // no overflow memcpy) occurs; instead we observe the exact header/body
  // bookkeeping that the vulnerable readHeader sizing relies on.
  pcl::io::ply::ply_parser parser;

  // element_definition_callback: fires for every "element <name> <count>".
  // A duplicate / redefined "element vertex" line changes the count here.
  parser.element_definition_callback(
    [](const std::string &name, std::size_t count)
      -> std::tuple<std::function<void()>, std::function<void()> >
    {
      g_cur_element = name;
      if (name == "vertex")
      {
        ++g_element_decls;
        if (g_element_decls == 1)
          g_declared_first = count;
        g_declared_last = count;
      }
      bool is_vertex = (name == "vertex");
      auto begin = [is_vertex]() { g_in_vertex = is_vertex; };
      auto end   = []() { g_in_vertex = false; };
      return std::make_tuple(begin, end);
    });

  // scalar_property_definition_callbacks: register a float handler so the
  // ascii/float body path (same as the crash) is actually walked, counting
  // the values the body delivers so we can compare to the declared count.
  pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type
    scalar_callbacks;

  pcl::io::ply::at<float>(scalar_callbacks) =
    [](const std::string & /*element_name*/, const std::string & /*property_name*/)
      -> std::function<void(float)>
    {
      if (g_in_vertex)
        ++g_scalar_defs;
      bool counts = g_in_vertex;
      return [counts](float /*value*/)
        {
          if (counts)
            ++g_scalar_values;
        };
    };

  parser.scalar_property_definition_callbacks(scalar_callbacks);

  // Silence / stub the other callbacks the parser may invoke.
  parser.info_callback([](std::size_t, const std::string &) {});
  parser.warning_callback([](std::size_t, const std::string &) {});
  parser.error_callback([](std::size_t, const std::string &) {});
  parser.obj_info_callback([](const std::string &) {});
  parser.end_header_callback([]() { return true; });
  parser.comment_callback([](const std::string &) {});
  parser.magic_callback([]() {});
  parser.format_callback([](pcl::io::ply::format_type, const std::string &) {});

  // list property definitions: provide stubs so list-bearing headers parse.
  pcl::io::ply::ply_parser::list_property_definition_callbacks_type
    list_callbacks;
  parser.list_property_definition_callbacks(list_callbacks);

  parser.parse(filename);

  unlink(filename);

  // ---- Metamorphic / root-cause oracle -------------------------------------
  // PLYReader::endHeaderCallback sizes cloud_->data from the declared vertex
  // count, and the per-vertex callbacks write row vertex_count_ assuming the
  // body never delivers more rows than were allocated.  When "element vertex"
  // is declared more than once with different counts, the sizing uses one
  // value while the body (and the write index) advances by another.
  //
  // Any correct implementation must keep ONE consistent vertex count between
  // what it allocates for and what it accepts from the body.  If the header
  // declared vertex more than once with disagreeing counts, the allocation is
  // ambiguous: that is the exact assumption the crash violates.
  if (g_element_decls >= 2 && g_declared_first != g_declared_last)
  {
    fprintf(stderr,
      "[oracle:dup-element-vertex] 'element vertex' declared %d times with "
      "disagreeing counts first=%zu last=%zu; vertex sizing is ambiguous "
      "(allocation may not cover body writes)\n",
      g_element_decls, g_declared_first, g_declared_last);
    std::abort();
  }

  // Independent of duplication: if the body delivered more scalar values than
  // (declared_last_count * scalar_defs_per_vertex), a per-vertex write would
  // have run past the row count the allocation was sized for.
  if (g_scalar_defs > 0)
  {
    std::size_t expected = g_declared_last * g_scalar_defs;
    if (g_scalar_values > expected)
    {
      fprintf(stderr,
        "[oracle:body-overrun] body delivered %zu vertex scalar values but "
        "header sized for %zu (count=%zu * props=%zu); write index would "
        "exceed allocated rows\n",
        g_scalar_values, expected, g_declared_last, g_scalar_defs);
      std::abort();
    }
  }

  return 0;
}