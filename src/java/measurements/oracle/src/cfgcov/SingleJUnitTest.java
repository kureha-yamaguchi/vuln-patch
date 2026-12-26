package cfgcov;

import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestResult;
import junit.framework.TestSuite;
import java.nio.file.Path;

/** Run a named JUnit 3 test through its normal setup, test and teardown. */
public final class SingleJUnitTest {
    private static void verifyOrigin(Class<?> type, String expected) throws Exception {
        Path loaded = Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
        if (!loaded.toRealPath().equals(Path.of(expected).toRealPath()))
            throw new IllegalStateException("Unexpected class origin for " + type + ": " + loaded);
    }

    static TestResult run(String[] args) throws Exception {
        Class<? extends TestCase> testClass = Class.forName(args[0]).asSubclass(TestCase.class);
        verifyOrigin(testClass, args[2]);
        verifyOrigin(Class.forName(args[3], false, testClass.getClassLoader()), args[4]);
        Test test = TestSuite.createTest(testClass, args[1]);
        TestResult result = new TestResult();
        test.run(result);
        return result;
    }

    public static void main(String[] args) throws Exception {
        TestResult result = run(args);
        if (result.runCount() != 1 || !result.wasSuccessful())
            throw new AssertionError("JUnit run count=" + result.runCount() + " errors="
                + java.util.Collections.list(result.errors()) + " failures="
                + java.util.Collections.list(result.failures()));
        System.out.println("PASS " + args[0] + "#" + args[1]);
    }
}
