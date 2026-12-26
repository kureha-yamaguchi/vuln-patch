package cfgcov;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import jdk.internal.org.objectweb.asm.ClassReader;
import jdk.internal.org.objectweb.asm.ClassWriter;
import jdk.internal.org.objectweb.asm.Opcodes;
import jdk.internal.org.objectweb.asm.Type;
import jdk.internal.org.objectweb.asm.tree.*;

/** Recognize straight-line assertEquals(literal, selected(literals...)) calls.
 * The original assertion stays in place. Only normal return reaches its probe. */
public final class JUnitAssertionProbes implements Opcodes {
    private static final Set<String> ASSERT_CLASSES = Set.of(
        "junit/framework/Assert", "junit/framework/TestCase", "org/junit/Assert");

    private static boolean intLiteral(AbstractInsnNode node) {
        int op = node.getOpcode();
        return (op >= ICONST_M1 && op <= ICONST_5) || op == BIPUSH || op == SIPUSH
            || (node instanceof LdcInsnNode ldc && ldc.cst instanceof Integer);
    }

    private static int instrument(MethodNode method, String target) {
        if (!method.tryCatchBlocks.isEmpty())
            throw new IllegalArgumentException("JUnit test exception handlers unsupported");
        List<AbstractInsnNode> code = new ArrayList<>();
        for (AbstractInsnNode node : method.instructions)
            if (node.getOpcode() >= 0) code.add(node);
        int pos = 0;
        int count = 0;
        while (pos < code.size() - 1) {
            boolean message = code.get(pos) instanceof LdcInsnNode ldc && ldc.cst instanceof String;
            if (message) pos++;
            int first = pos;
            while (pos < code.size() && intLiteral(code.get(pos))) pos++;
            if (pos >= code.size() || !(code.get(pos) instanceof MethodInsnNode call)
                || call.getOpcode() != INVOKESTATIC
                || !(call.owner + "#" + call.name + "#" + call.desc).equals(target)
                || !call.desc.matches("\\([IZBCS]*\\)[IZBCS]")
                || pos - first != 1 + Type.getArgumentTypes(call.desc).length)
                throw new IllegalArgumentException("expected literal oracle and inputs to " + target
                    + " at instruction " + first);
            pos++;
            if (pos >= code.size() || !(code.get(pos) instanceof MethodInsnNode assertion)
                || assertion.getOpcode() != INVOKESTATIC || !ASSERT_CLASSES.contains(assertion.owner)
                || !assertion.name.equals("assertEquals")
                || !assertion.desc.matches(message ? "\\(Ljava/lang/String;([IZBCS])\\1\\)V"
                                                  : "\\(([IZBCS])\\1\\)V"))
                throw new IllegalArgumentException("expected direct primitive JUnit assertEquals"
                    + " at instruction " + pos);
            InsnList probe = new InsnList();
            probe.add(new InsnNode(ICONST_1));
            probe.add(new InsnNode(ICONST_1));
            probe.add(new MethodInsnNode(INVOKESTATIC, "cfgcov/Recorder", "oracle", "(ZZ)V", false));
            method.instructions.insert(assertion, probe);
            count++;
            pos++;
        }
        if (count == 0 || pos != code.size() - 1 || code.get(pos).getOpcode() != RETURN)
            throw new IllegalArgumentException("expected assertions followed by a void return");
        return count;
    }

    public static void main(String[] args) throws Exception {
        Path input = Path.of(args[0]), output = Path.of(args[1]);
        ClassReader reader = new ClassReader(Files.readAllBytes(input));
        ClassNode test = new ClassNode();
        reader.accept(test, 0);
        for (MethodNode method : test.methods) {
            if (method.name.equals(args[2]) && method.desc.equals("()V")) {
                int count = instrument(method, args[3]);
                ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
                test.accept(writer);
                Files.createDirectories(output.getParent());
                Files.write(output, writer.toByteArray());
                System.out.println(count);
                return;
            }
        }
        throw new IllegalArgumentException("missing JUnit test method " + args[2]);
    }
}
