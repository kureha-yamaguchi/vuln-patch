package cfgcov;

import junit.framework.TestResult;

/** Preserve JUnit's failure/error distinction and the original assertion traceback. */
public final class MutationJUnitTest {
    public static void main(String[] args) throws Exception {
        TestResult result;
        try {
            result = SingleJUnitTest.run(args);
        } catch (ClassFormatError | VerifyError invalid) {
            invalid.printStackTrace();
            System.exit(12);
            return;
        }
        if (result.runCount() != 1)
            throw new IllegalStateException("Expected one JUnit test, ran " + result.runCount());
        if (result.errorCount() > 0) {
            Throwable error = result.errors().nextElement().thrownException();
            error.printStackTrace();
            System.exit(error instanceof ClassFormatError || error instanceof VerifyError ? 12 : 11);
        }
        if (result.failureCount() == 1) {
            result.failures().nextElement().thrownException().printStackTrace();
            System.exit(10);
        }
        if (!result.wasSuccessful())
            throw new IllegalStateException("Unexpected JUnit failure count " + result.failureCount());
        System.out.println("PASS " + args[0] + "#" + args[1]);
    }
}
