#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <functional>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>

// Route-in: drive the low-level pcl::io::ply::ply_parser directly, registering
// our OWN callbacks.  This exercises ply_parser::parse + parse_scalar_property
// and the element-begin/end + property-definition callback machinery that the
// PLYReader-based harnesses reach only indirectly.  We add an ORACLE: the number
// of scalar property values the body actually yields must not exceed the number
// implied by the declared element instance count times the number of declared
// scalar properties.  That is exactly the invariant vertexScalarPropertyCallback
// assumes and the root cause violates -- so we can catch a mis-sized / over-read
// body even on a build where the heap-overflow symptom has been suppressed.

namespace {

struct ParseState {
  // Per current element definition
  unsigned long declared_instances = 0;      // from element_definition_callback
  unsigned long scalar_props = 0;            // scalar properties declared on current element
  unsigned long list_props = 0;
  // Running counts over the body
  unsigned long scalar_values_seen = 0;      // across all elements' scalar property reads
  unsigned long expected_scalar_values = 0;  // sum over elements of instances*scalar_props
  bool oracle_tripped = false;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // --- Preserve the reference harness's byte->API mapping exactly so the
  //     recorded PoC remains a valid seed: write the raw bytes to a temp file
  //     and feed that file to a PLY reader. ---
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_plyparse.%d", (int)getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, 1, size, fp);
  fclose(fp);

  std::string fname(filename);

  // ------------------------------------------------------------------
  // ROUTE 1 (new): low-level ply_parser with our own callbacks + oracle.
  // ------------------------------------------------------------------
  {
    using namespace pcl::io::ply;

    ply_parser parser;
    ParseState state;

    // Swallow errors/warnings quietly (don't let the parser's default
    // std::cerr spam dominate runtime).
    parser.error_callback ([](std::size_t, const std::string &) {});
    parser.warning_callback ([](std::size_t, const std::string &) {});
    parser.info_callback ([](std::size_t, const std::string &) {});

    // element definition: (name, count) -> (begin_cb, end_cb)
    parser.element_definition_callback (
      [&state](const std::string & /*name*/, std::size_t count)
          -> std::tuple<std::function<void()>, std::function<void()> > {
        state.declared_instances = static_cast<unsigned long>(count);
        state.scalar_props = 0;
        state.list_props = 0;
        auto begin = [&state]() {
          // begin of element block: finalize contribution of previous element
          state.expected_scalar_values +=
              state.declared_instances * state.scalar_props;
        };
        auto end = [&state]() {};
        return std::make_tuple(begin, end);
      });

    // scalar property definition: must return a callback invoked per value.
    scalar_property_definition_callbacks_type scalar_cbs;

    // Build one definition handler per scalar type we care about. The
    // definition callback increments the declared scalar-property counter and
    // returns a value-callback that increments the running seen-counter and
    // runs the root-cause oracle.
    auto make_counting_handler = [&state](auto tag) {
      using value_type = decltype(tag);
      return [&state](const std::string & /*el*/, const std::string & /*prop*/)
                 -> std::function<void(value_type)> {
        state.scalar_props += 1;
        return [&state](value_type /*v*/) {
          state.scalar_values_seen += 1;
          // ORACLE: the body yielded more scalar values than the declared
          // element counts could account for. This is the exact assumption
          // vertexScalarPropertyCallback makes when it indexes cloud_->data.
          if (!state.oracle_tripped &&
              state.expected_scalar_values != 0 &&
              state.scalar_values_seen > state.expected_scalar_values) {
            state.oracle_tripped = true;
            fprintf(stderr,
                    "[oracle:scalar_count_overrun] parsed %lu scalar values "
                    "but declared counts allow only %lu\n",
                    state.scalar_values_seen, state.expected_scalar_values);
            std::abort();
          }
        };
      };
    };

    // Register handlers for the common scalar types via the templated setter
    // ply_parser::scalar_property_definition_callbacks (member) uses the
    // callbacks map keyed by type. We assign through the public map via the
    // parser's own at<>() accessor exposed on the callbacks struct.
    scalar_cbs.get<int8>()   = make_counting_handler(int8{});
    scalar_cbs.get<int16>()  = make_counting_handler(int16{});
    scalar_cbs.get<int32>()  = make_counting_handler(int32{});
    scalar_cbs.get<uint8>()  = make_counting_handler(uint8{});
    scalar_cbs.get<uint16>() = make_counting_handler(uint16{});
    scalar_cbs.get<uint32>() = make_counting_handler(uint32{});
    scalar_cbs.get<float32>() = make_counting_handler(float32{});
    scalar_cbs.get<float64>() = make_counting_handler(float64{});

    parser.scalar_property_definition_callbacks (scalar_cbs);

    // list property definition: count how many list properties exist and
    // consume their elements harmlessly.
    list_property_definition_callbacks_type list_cbs;

    auto make_list_handler = [&state](auto size_tag, auto elem_tag) {
      using size_type = decltype(size_tag);
      using elem_type = decltype(elem_tag);
      return [&state](const std::string & /*el*/, const std::string & /*prop*/)
                 -> std::tuple<std::function<void(size_type)>,
                               std::function<void(elem_type)>,
                               std::function<void()> > {
        state.list_props += 1;
        auto begin = [](size_type) {};
        auto value = [](elem_type) {};
        auto end = []() {};
        return std::make_tuple(begin, value, end);
      };
    };

    list_cbs.get<uint8, int32>()   = make_list_handler(uint8{}, int32{});
    list_cbs.get<uint8, uint32>()  = make_list_handler(uint8{}, uint32{});
    list_cbs.get<uint8, float32>() = make_list_handler(uint8{}, float32{});
    list_cbs.get<uint8, float64>() = make_list_handler(uint8{}, float64{});
    list_cbs.get<uint32, int32>()  = make_list_handler(uint32{}, int32{});
    list_cbs.get<uint32, float32>()= make_list_handler(uint32{}, float32{});
    list_cbs.get<int32, int32>()   = make_list_handler(int32{}, int32{});
    list_cbs.get<int32, float32>() = make_list_handler(int32{}, float32{});

    parser.list_property_definition_callbacks (list_cbs);

    // Drive the parser over the raw file. This is a public entry point
    // (ply_parser::parse) that no accepted harness calls, and it walks the
    // same parse_scalar_property machinery named in the crash stack.
    parser.parse (fname);
  }

  // ------------------------------------------------------------------
  // ROUTE 2 (anchor): keep the recorded PoC valid by also driving the
  // PLYReader path, same bytes, same file. On the vulnerable build this
  // reproduces the known overflow; on the fixed build the oracle above
  // may already have fired for sibling inputs.
  // ------------------------------------------------------------------
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read (fname, cloud_blob);
  }

  unlink(filename);
  return 0;
}