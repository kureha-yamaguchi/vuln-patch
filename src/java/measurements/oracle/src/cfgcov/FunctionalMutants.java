package cfgcov;
import java.nio.file.*;
import java.util.*;
import jdk.internal.org.objectweb.asm.*;
import jdk.internal.org.objectweb.asm.tree.*;

/** Deterministic single-instruction comparison/arithmetic mutants for
 * ordinary local functional regression testing. Same-width stack effects. */
public class FunctionalMutants {
    static int[] alternatives(int op) {
        switch(op) {
            case Opcodes.IADD: return new int[]{Opcodes.ISUB};
            case Opcodes.ISUB: return new int[]{Opcodes.IADD};
            case Opcodes.IMUL: return new int[]{Opcodes.IADD};
            case Opcodes.IF_ICMPLT: return new int[]{Opcodes.IF_ICMPLE,Opcodes.IF_ICMPGE};
            case Opcodes.IF_ICMPLE: return new int[]{Opcodes.IF_ICMPLT,Opcodes.IF_ICMPGT};
            case Opcodes.IF_ICMPGT: return new int[]{Opcodes.IF_ICMPGE,Opcodes.IF_ICMPLE};
            case Opcodes.IF_ICMPGE: return new int[]{Opcodes.IF_ICMPGT,Opcodes.IF_ICMPLT};
            case Opcodes.IF_ICMPEQ: return new int[]{Opcodes.IF_ICMPNE};
            case Opcodes.IF_ICMPNE: return new int[]{Opcodes.IF_ICMPEQ};
            case Opcodes.IFLT: return new int[]{Opcodes.IFLE,Opcodes.IFGE};
            case Opcodes.IFLE: return new int[]{Opcodes.IFLT,Opcodes.IFGT};
            case Opcodes.IFGT: return new int[]{Opcodes.IFGE,Opcodes.IFLE};
            case Opcodes.IFGE: return new int[]{Opcodes.IFGT,Opcodes.IFLT};
            case Opcodes.IFEQ: return new int[]{Opcodes.IFNE};
            case Opcodes.IFNE: return new int[]{Opcodes.IFEQ};
            default: return new int[0];
        }
    }
    static ClassNode parse(byte[] bytes) {
        ClassNode c=new ClassNode(Opcodes.ASM8);
        new ClassReader(bytes).accept(c,0); return c;
    }
    static MethodNode find(ClassNode node,String name,String desc) {
        return node.methods.stream().filter(m->m.name.equals(name)&&m.desc.equals(desc)).findFirst().orElseThrow();
    }
    static List<AbstractInsnNode> ops(MethodNode m) {
        List<AbstractInsnNode> result=new ArrayList<>();
        for(AbstractInsnNode n:m.instructions.toArray()) if(n.getOpcode()>=0) result.add(n);
        return result;
    }
    public static void main(String[] args) throws Exception {
        byte[] original=Files.readAllBytes(Paths.get(args[0]));
        ClassNode c=parse(original); List<AbstractInsnNode> instructions=ops(find(c,args[1],args[2]));
        Path out=Paths.get(args[3]); Files.createDirectory(out);
        System.out.println("id\tinstruction\tfrom\tto");
        for(int i=0;i<instructions.size();i++) {
            int op=instructions.get(i).getOpcode();
            for(int alt:alternatives(op)) {
                ClassNode mutated=parse(original); MethodNode m=find(mutated,args[1],args[2]); AbstractInsnNode n=ops(m).get(i);
                if(n instanceof JumpInsnNode) ((JumpInsnNode)n).setOpcode(alt);
                else m.instructions.set(n,new InsnNode(alt));
                ClassWriter writer=new ClassWriter(0); mutated.accept(writer);
                String id="i"+i+"_"+op+"_"+alt;
                Path path=out.resolve(id).resolve(c.name+".class");
                Files.createDirectories(path.getParent()); Files.write(path,writer.toByteArray());
                System.out.println(id+"\t"+i+"\t"+op+"\t"+alt);
            }
        }
    }
}
