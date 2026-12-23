import java.nio.file.*;
import java.util.*;
import java.io.*;

/** Exercises the existing checked-coverage fixture and emits actual raw
 * dependency events / predicate operands. This is an audited source-level
 * fixture, not a dynamic bytecode slicer for arbitrary Java code. */
public class CheckedCoverageValidation {
    static String q(String s) { return "\"" + s.replace("\\","\\\\").replace("\"","\\\"") + "\""; }
    static String arr(Collection<?> values) {
        StringJoiner j = new StringJoiner(",", "[", "]");
        for (Object value: values) j.add(value instanceof Number ? value.toString() : q(value.toString()));
        return j.toString();
    }
    static void run(Path dir, String mutant, String policy, boolean partial) throws IOException {
        CheckedCoverageSmoke.trace.clear();
        List<String> assertions = new ArrayList<>(), observations = new ArrayList<>();
        int inputs=0, failures=0, labelFailures=0, numericFailures=0;
        for (int units: new int[]{1,3,7}) for (boolean premium: new boolean[]{false,true}) {
            if (partial && premium) continue;
            var got = CheckedCoverageSmoke.instrumented(units,premium,mutant);
            var plain = CheckedCoverageSmoke.original(units,premium,mutant);
            if (!plain[0].equals(got.amount().value()) || !plain[1].equals(got.label().value()))
                throw new AssertionError("Instrumentation changed output");
            inputs++;
            String labelExpected = premium ? "premium" : "standard";
            boolean labelOk = got.label().value().equals(labelExpected);
            labelFailures += labelOk ? 0 : 1;
            assertions.add("{\"id\":\"label\",\"evaluated\":true,\"valid\":true,\"operands\":["+got.label().event()+"],\"passed\":"+labelOk+"}");
            boolean numericOk=true;
            int expected=units*(premium?8:10);
            if (!policy.equals("weak")) {
                numericOk = policy.equals("range") ? got.amount().value()>=0 : got.amount().value()==expected;
                numericFailures += numericOk ? 0 : 1;
                assertions.add("{\"id\":"+q(policy)+",\"evaluated\":true,\"valid\":true,\"operands\":["+got.amount().event()+"],\"passed\":"+numericOk+"}");
            }
            failures+=labelOk && numericOk ? 0 : 1;
            observations.add("{\"units\":"+units+",\"premium\":"+premium+
                ",\"amount\":"+got.amount().value()+",\"label\":"+q(got.label().value())+
                ",\"expected_amount\":"+expected+",\"expected_label\":"+q(labelExpected)+
                ",\"label_passed\":"+labelOk+",\"numeric_passed\":"+numericOk+"}");
        }
        List<String> events = new ArrayList<>();
        for (int i=0;i<CheckedCoverageSmoke.trace.size();i++) {
            var e=CheckedCoverageSmoke.trace.get(i);
            events.add("{\"id\":"+i+",\"site\":"+q(e.site())+",\"parents\":"+arr(e.parents())+"}");
        }
        String file=mutant+"-"+policy+(partial?"-partial":"")+".json";
        Files.writeString(dir.resolve(file),"{\"complete\":true,\"parity_passed\":true,\"trace_kind\":\"audited_fixture\","+
            "\"variant\":"+q(mutant)+",\"policy\":"+q(policy)+",\"inputs\":"+inputs+",\"failing_inputs\":"+failures+
            ",\"label_failures\":"+labelFailures+",\"numeric_failures\":"+numericFailures+
            ",\"universe\":"+arr(new TreeSet<>(CheckedCoverageSmoke.UNIVERSE))+
            ",\"root\":"+arr(new TreeSet<>(CheckedCoverageSmoke.ROOT))+
            ",\"events\":["+String.join(",",events)+"],\"assertions\":["+String.join(",",assertions)+
            "],\"observations\":["+String.join(",",observations)+"]}");
    }
    public static void main(String[] args) throws IOException {
        Path out=Path.of(args[0]); Files.createDirectories(out);
        for(String variant: new String[]{"reference","rate","premiumDiscount","standardDiscount","amount","label"})
            for(String policy: new String[]{"weak","range","strong"})
                run(out,variant,policy,false);
        run(out,"reference","strong",true);
    }
}
