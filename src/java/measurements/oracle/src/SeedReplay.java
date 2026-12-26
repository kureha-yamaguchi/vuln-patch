import java.lang.reflect.Method;
import java.lang.reflect.InvocationTargetException;
import java.nio.file.Files;
import java.nio.file.Paths;
import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.driver.FuzzedDataProviderImpl;

/** Run exact archived inputs and record each observable harness outcome. */
public final class SeedReplay {
    public static void main(String[] args) throws Exception {
        Class<?> target = Class.forName(args[0]);
        for (Method m : target.getMethods()) {
            if (m.getName().equals("fuzzerInitialize") || m.getName().equals("fuzzerTearDown"))
                throw new IllegalArgumentException("Unsupported harness lifecycle");
        }
        Method entry;
        try {
            entry = target.getMethod("fuzzerTestOneInput", byte[].class);
        } catch (NoSuchMethodException e) {
            entry = target.getMethod("fuzzerTestOneInput", FuzzedDataProvider.class);
        }
        for (int i = 1; i < args.length; i++) {
            byte[] bytes = Files.readAllBytes(Paths.get(args[i]));
            try {
                if (entry.getParameterTypes()[0] == byte[].class) {
                    entry.invoke(null, (Object) bytes);
                } else {
                    try (FuzzedDataProviderImpl data = FuzzedDataProviderImpl.withJavaData(bytes)) {
                        entry.invoke(null, data);
                    }
                }
                System.out.println("REPLAY\t" + i + "\tPASS");
            } catch (InvocationTargetException thrown) {
                Throwable cause = thrown.getCause();
                String message = cause.getMessage() == null ? "" : cause.getMessage();
                String encoded = java.util.Base64.getEncoder().encodeToString(
                    message.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                System.out.println("REPLAY\t" + i + "\tTHROW\t"
                    + cause.getClass().getName() + "\t" + encoded);
            }
        }
    }
}
