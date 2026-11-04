#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

#include <unistd.h>

// H5: drive the fuzz bytes through pcl::io::ply::ply_parser directly, exercising
// the list-property definition / begin / element / end callback machinery, a
// route no accepted harness takes (none register list_property callbacks or call
// ply_parser::parse directly). We also install an oracle that verifies the number
// of list-element values actually delivered by the parser matches the count the
// parser announced for each list — a relation any correct list parser must honor.

namespace {

using namespace pcl::io::ply;

// Oracle state, per element instance.
struct ListTracker
{
  // announced size for the current list, and how many values we actually got.
  std::size_t announced = 0;
  std::size_t received  = 0;
  bool        in_list   = false;
};

ListTracker g_tracker;

// scalar property sink (needed so float/other scalar properties parse cleanly)
template <typename T>
void scalar_sink (T /*value*/) {}

// list property: begin tells us the declared count, each element appends one,
// end lets us check the relation.
template <typename SizeT, typename ScalarT>
void list_begin (SizeT count)
{
  g_tracker.in_list  = true;
  g_tracker.announced = static_cast<std::size_t> (count);
  g_tracker.received  = 0;
}

template <typename SizeT, typename ScalarT>
void list_element (ScalarT /*value*/)
{
  if (g_tracker.in_list)
    ++g_tracker.received;
}

template <typename SizeT, typename ScalarT>
void list_end ()
{
  if (g_tracker.in_list)
  {
    // Oracle: a correct list parser delivers exactly the announced number of
    // elements between begin and end. Any mismatch means the parser's declared
    // count disagreed with the values it actually read — the same trust-the-count
    // assumption that underlies the overflow root cause.
    if (g_tracker.received != g_tracker.announced)
    {
      fprintf (stderr,
               "[oracle:list_count] announced=%zu received=%zu\n",
               g_tracker.announced, g_tracker.received);
      std::abort ();
    }
  }
  g_tracker.in_list = false;
}

// scalar property definition callback: return a scalar sink.
template <typename ScalarT>
std::function<void (ScalarT)>
scalar_def (const std::string& /*e*/, const std::string& /*p*/)
{
  return &scalar_sink<ScalarT>;
}

// list property definition callback: return the begin/element/end triple.
template <typename SizeT, typename ScalarT>
std::tuple<std::function<void (SizeT)>,
           std::function<void (ScalarT)>,
           std::function<void ()> >
list_def (const std::string& /*e*/, const std::string& /*p*/)
{
  return std::tuple<std::function<void (SizeT)>,
                    std::function<void (ScalarT)>,
                    std::function<void ()> > (
      &list_begin<SizeT, ScalarT>,
      &list_element<SizeT, ScalarT>,
      &list_end<SizeT, ScalarT>);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0)
    return 0;

  char filename[256];
  snprintf (filename, sizeof (filename), "/tmp/ply_h5.%d", (int) getpid ());

  // Preserve the reference harness's exact byte-to-API mapping: write the raw
  // bytes to a file and hand that file to the PLY machinery unchanged.
  {
    FILE *fp = fopen (filename, "wb");
    if (!fp)
      return 0;
    fwrite (data, 1, size, fp);
    fclose (fp);
  }

  // ---- Route 1 (NEW): drive the raw bytes through ply_parser directly, with
  // list-property callbacks registered. This reaches parse_list_property /
  // vertexListPropertyCallback-style machinery via a public entry point
  // (ply_parser::parse) that no accepted harness calls, and runs our oracle.
  {
    ply_parser parser;

    // silence/absorb diagnostics so parsing proceeds instead of aborting early.
    parser.error_callback   ([] (std::size_t, const std::string&) {});
    parser.warning_callback ([] (std::size_t, const std::string&) {});

    // element lifecycle: allocate nothing; just let the body be walked.
    parser.element_definition_callback (
        [] (const std::string& /*name*/, std::size_t /*count*/)
            -> std::tuple<std::function<void ()>, std::function<void ()> > {
          return std::tuple<std::function<void ()>, std::function<void ()> > (
              [] () {}, [] () {});
        });

    // scalar property definitions for the common PLY scalar types.
    ply_parser::scalar_property_definition_callbacks_type scalar_cbs;
    at<int8>   (scalar_cbs) = &scalar_def<int8>;
    at<int16>  (scalar_cbs) = &scalar_def<int16>;
    at<int32>  (scalar_cbs) = &scalar_def<int32>;
    at<uint8>  (scalar_cbs) = &scalar_def<uint8>;
    at<uint16> (scalar_cbs) = &scalar_def<uint16>;
    at<uint32> (scalar_cbs) = &scalar_def<uint32>;
    at<float32>(scalar_cbs) = &scalar_def<float32>;
    at<float64>(scalar_cbs) = &scalar_def<float64>;
    parser.scalar_property_definition_callbacks (scalar_cbs);

    // list property definitions with oracle-instrumented callbacks.
    ply_parser::list_property_definition_callbacks_type list_cbs;
    at<uint8,  int32> (list_cbs) = &list_def<uint8,  int32>;
    at<uint8,  uint32>(list_cbs) = &list_def<uint8,  uint32>;
    at<uint8,  float32>(list_cbs)= &list_def<uint8,  float32>;
    at<uint8,  float64>(list_cbs)= &list_def<uint8,  float64>;
    at<uint8,  int8>  (list_cbs) = &list_def<uint8,  int8>;
    at<uint8,  uint8> (list_cbs) = &list_def<uint8,  uint8>;
    at<uint16, int32> (list_cbs) = &list_def<uint16, int32>;
    at<uint32, int32> (list_cbs) = &list_def<uint32, int32>;
    at<int32,  int32> (list_cbs) = &list_def<int32,  int32>;
    parser.list_property_definition_callbacks (list_cbs);

    g_tracker = ListTracker ();

    parser.parse (filename);
  }

  // ---- Route 2 (anchor): also feed the identical bytes to the high-level
  // PLYReader path so the recorded PoC still exercises the known region on the
  // vulnerable build; on the fixed build this runs to completion.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read (filename, cloud_blob);
  }

  unlink (filename);
  return 0;
}