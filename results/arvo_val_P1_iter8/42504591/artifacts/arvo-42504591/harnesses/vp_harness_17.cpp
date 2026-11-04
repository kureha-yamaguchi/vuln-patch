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

// This harness opens a NEW route into the scalar-property callback region:
// instead of going through pcl::PLYReader::read (the reference harness path),
// it drives the raw PoC bytes directly through the public
// pcl::io::ply::ply_parser, installing scalar-property callbacks the way
// ply_to_ply_converter::scalar_property_callback does (H6). This exercises
// ply_parser::parse and parse_scalar_property<T> along a path no accepted
// harness reaches, while re-using the same bytes-to-file mapping as the
// reference harness so the recorded PoC stays a valid seed.

namespace {

// Mimics ply_to_ply_converter::scalar_property_callback: a sibling consumer of
// the same scalar-property mechanism that trusts the declared vertex count /
// per-point layout. We index a bounded buffer sized from the DECLARED element
// count, so a mismatch between declared-count and emitted scalar callbacks is
// observable as either an ASan overflow (if we let it run unbounded) or via an
// explicit oracle below.
struct ConverterState
{
  // Sized from the declared element count * declared property count.
  std::vector<double> sink;
  std::size_t declared_total = 0;   // declared_count * properties per element
  std::size_t emitted = 0;          // scalar callbacks actually fired
  bool overflow_detected = false;
};

ConverterState* g_state = nullptr;

template <typename ScalarType>
void scalar_property_callback (ScalarType scalar)
{
  if (!g_state)
    return;

  // Sibling of the trusted-count write: the converter assumes the number of
  // scalar values never exceeds declared_total. Detect the exact violation the
  // root cause describes (emitted > declared) without performing an actual OOB
  // write ourselves -- this is the metamorphic/oracle route.
  std::size_t idx = g_state->emitted;
  g_state->emitted++;

  if (idx < g_state->sink.size ())
  {
    g_state->sink[idx] = static_cast<double> (scalar);
  }
  else
  {
    g_state->overflow_detected = true;
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size == 0)
    return 0;

  // --- Route A: public ply_parser driven directly (new route) -------------
  // Write the raw PoC bytes to a temp file (same bytes-to-API mapping as the
  // reference harness: no length prefix, no re-encoding).
  char filename[256];
  std::snprintf (filename, sizeof (filename), "/tmp/ply2ply.%d", (int) getpid ());

  {
    FILE *fp = std::fopen (filename, "wb");
    if (!fp)
      return 0;
    std::fwrite (data, 1, size, fp);
    std::fclose (fp);
  }

  ConverterState state;
  g_state = &state;

  try
  {
    pcl::io::ply::ply_parser parser;

    // Install the converter-style callbacks. We reconstruct the element /
    // property definition flow the way ply2ply does: when an element is
    // declared we learn its count, and when a scalar property is declared we
    // return a callback that fires scalar_property_callback<T> for each value.
    std::size_t current_element_count = 0;

    // element_definition_callback: capture declared count, allocate sink lazily
    // based on declared count so a count/data mismatch is observable.
    auto element_cb = [&] (const std::string& /*element_name*/,
                           std::size_t count,
                           pcl::io::ply::ply_parser::element_begin_callback_type& begin_cb,
                           pcl::io::ply::ply_parser::element_end_callback_type& /*end_cb*/)
    {
      current_element_count = count;
      begin_cb = [&, count] ()
      {
        // Size the sink from the declared count (trusted-count assumption).
        // One slot per declared element; properties append within.
        // Keep modest to stay fast but still smaller than an overrun.
        std::size_t total = count;
        if (total > (std::size_t) (1u << 20))
          total = (std::size_t) (1u << 20);
        state.sink.assign (total, 0.0);
        state.declared_total = total;
        state.emitted = 0;
      };
    };
    parser.element_definition_callback (element_cb);

    // scalar_property_definition_callback: for each declared scalar property,
    // hand back the converter's scalar_property_callback<T>. This is the H6
    // sibling consumer of the same mechanism.
    pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

    pcl::io::ply::at<pcl::io::ply::float32> (scalar_cbs) =
      [] (const std::string&, const std::string&)
      -> pcl::io::ply::ply_parser::scalar_property_callback_type<pcl::io::ply::float32>::type
      { return &scalar_property_callback<pcl::io::ply::float32>; };

    pcl::io::ply::at<pcl::io::ply::float64> (scalar_cbs) =
      [] (const std::string&, const std::string&)
      -> pcl::io::ply::ply_parser::scalar_property_callback_type<pcl::io::ply::float64>::type
      { return &scalar_property_callback<pcl::io::ply::float64>; };

    pcl::io::ply::at<pcl::io::ply::int8> (scalar_cbs) =
      [] (const std::string&, const std::string&)
      -> pcl::io::ply::ply_parser::scalar_property_callback_type<pcl::io::ply::int8>::type
      { return &scalar_property_callback<pcl::io::ply::int8>; };

    pcl::io::ply::at<pcl::io::ply::uint8> (scalar_cbs) =
      [] (const std::string&, const std::string&)
      -> pcl::io::ply::ply_parser::scalar_property_callback_type<pcl::io::ply::uint8>::type
      { return &scalar_property_callback<pcl::io::ply::uint8>; };

    pcl::io::ply::at<pcl::io::ply::int16> (scalar_cbs) =
      [] (const std::string&, const std::string&)
      -> pcl::io::ply::ply_parser::scalar_property_callback_type<pcl::io::ply::int16>::type
      { return &scalar_property_callback<pcl::io::ply::int16>; };

    pcl::io::ply::at<pcl::io::ply::uint16> (scalar_cbs) =
      [] (const std::string&, const std::string&)
      -> pcl::io::ply::ply_parser::scalar_property_callback_type<pcl::io::ply::uint16>::type
      { return &scalar_property_callback<pcl::io::ply::uint16>; };

    pcl::io::ply::at<pcl::io::ply::int32> (scalar_cbs) =
      [] (const std::string&, const std::string&)
      -> pcl::io::ply::ply_parser::scalar_property_callback_type<pcl::io::ply::int32>::type
      { return &scalar_property_callback<pcl::io::ply::int32>; };

    pcl::io::ply::at<pcl::io::ply::uint32> (scalar_cbs) =
      [] (const std::string&, const std::string&)
      -> pcl::io::ply::ply_parser::scalar_property_callback_type<pcl::io::ply::uint32>::type
      { return &scalar_property_callback<pcl::io::ply::uint32>; };

    parser.scalar_property_definition_callbacks (scalar_cbs);

    // Drive the same bytes through the lower-level parser (route-in:
    // ply_parser::parse -> parse_scalar_property<T> -> scalar callback).
    parser.parse (filename);

    // Oracle: a correct implementation never feeds more scalar property
    // values than the declared element layout can hold. If the parser emitted
    // strictly more callbacks than the declared element count allocated, the
    // same divergence that sizes the PLYReader memcpy OOB is present here,
    // along a path ASan may not flag because our sink is bounds-checked.
    if (state.declared_total > 0 &&
        state.overflow_detected &&
        state.emitted > state.declared_total)
    {
      std::fprintf (stderr,
                    "[oracle:count-vs-emitted] declared_total=%zu emitted=%zu "
                    "(parser fed more scalar values than declared element layout)\n",
                    state.declared_total, state.emitted);
      std::abort ();
    }
  }
  catch (...)
  {
    g_state = nullptr;
    std::unlink (filename);
    return 0;
  }

  g_state = nullptr;

  // --- Route B: anchor. Drive the SAME bytes through the public PLYReader so
  // the recorded PoC still reaches the originally-crashing site on the
  // vulnerable build; on the fixed build this runs cleanly after route A.
  try
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read (filename, cloud_blob);
  }
  catch (...)
  {
    std::unlink (filename);
    return 0;
  }

  std::unlink (filename);
  return 0;
}