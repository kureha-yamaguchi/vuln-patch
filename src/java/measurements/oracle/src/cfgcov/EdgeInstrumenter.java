package cfgcov;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import jdk.internal.org.objectweb.asm.*;
import jdk.internal.org.objectweb.asm.tree.*;

/** Offline ASM rewriter: instrument original executable instruction transitions. */
public final class EdgeInstrumenter {
    /** Resolve frame merge types from the application classpath supplied to this tool. */
    private static final class ApplicationClassWriter extends ClassWriter {
        ApplicationClassWriter(ClassReader reader, int flags) { super(reader, flags); }
        @Override
        protected ClassLoader getClassLoader() { return EdgeInstrumenter.class.getClassLoader(); }
    }
    static final int ENTRY = -1, NORMAL_EXIT = -2, HANDLER_ENTRY = -4;
    static final String REC = "cfgcov/Recorder";
    private int nextMethod = 1;
    private final BufferedWriter manifest;
    EdgeInstrumenter(BufferedWriter manifest) { this.manifest = manifest; }
    static String json(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '\\': b.append("\\\\"); break;
                case '"': b.append("\\\""); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default: if(c<32) b.append(String.format("\\u%04x", (int)c)); else b.append(c);
            }
        }
        return b.append('"').toString();
    }
    static String hash(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
    static void number(InsnList l, int n) { l.add(new LdcInsnNode(n)); }
    static void call(InsnList l, String name, int method, int slot, int to) {
        number(l, method); l.add(new VarInsnNode(Opcodes.ILOAD, slot)); number(l,to);
        l.add(new MethodInsnNode(Opcodes.INVOKESTATIC, REC, name, "(III)V", false));
    }
    static boolean isReturn(int op) { return op>=Opcodes.IRETURN && op<=Opcodes.RETURN; }
    static int labelIndex(LabelNode label, List<AbstractInsnNode> insns, Map<AbstractInsnNode,Integer> indices) {
        AbstractInsnNode n = label;
        while(n!=null && n.getOpcode()<0) n=n.getNext();
        return n==null ? insns.size() : indices.get(n);
    }
    static void edge(Set<String> edges, int from, int to) { edges.add("["+from+","+to+"]"); }
    static int target(LabelNode l, List<AbstractInsnNode> insns, Map<AbstractInsnNode,Integer> indices) {
        int x=labelIndex(l,insns,indices);
        if(x>=insns.size()) throw new IllegalArgumentException("branch targets end of method");
        return x;
    }
    void instrumentMethod(ClassNode cls, MethodNode method, String digest) throws Exception {
        List<AbstractInsnNode> ops = new ArrayList<>(); Map<AbstractInsnNode,Integer> index = new IdentityHashMap<>();
        List<Integer> lines=new ArrayList<>(), opcodes=new ArrayList<>(), locals=new ArrayList<>(); int line=-1;
        for (AbstractInsnNode n : method.instructions.toArray()) {
            if(n instanceof LineNumberNode) line=((LineNumberNode)n).line;
            if(n.getOpcode()>=0) {
                if(n.getOpcode()==Opcodes.JSR || n.getOpcode()==Opcodes.RET)
                    throw new IllegalArgumentException("legacy JSR/RET unsupported: " + cls.name + "." + method.name);
                index.put(n,ops.size()); ops.add(n); lines.add(line); opcodes.add(n.getOpcode()); locals.add(n instanceof VarInsnNode ? ((VarInsnNode)n).var : n instanceof IincInsnNode ? ((IincInsnNode)n).var : -1);
            }
        }
        if(ops.isEmpty()) return; // abstract/native: no executable CFG
        final int mid=nextMethod++;
        if(mid >= (1<<28)) throw new IllegalArgumentException("too many methods");
        Set<String> edges=new LinkedHashSet<>(); edge(edges,ENTRY,0);
        for(int i=0;i<ops.size();i++) {
            AbstractInsnNode n=ops.get(i); int op=n.getOpcode();
            if(n instanceof JumpInsnNode) {
                edge(edges,i,target(((JumpInsnNode)n).label,ops,index));
                if(op!=Opcodes.GOTO) edge(edges,i,i+1);
            } else if(n instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode sw=(TableSwitchInsnNode)n;
                edge(edges,i,target(sw.dflt,ops,index));
                for(LabelNode label:sw.labels) edge(edges,i,target(label,ops,index));
            } else if(n instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode sw=(LookupSwitchInsnNode)n;
                edge(edges,i,target(sw.dflt,ops,index));
                for(LabelNode label:sw.labels) edge(edges,i,target(label,ops,index));
            } else if(isReturn(op)) edge(edges,i,NORMAL_EXIT);
            else if(op!=Opcodes.ATHROW) {
                if(i+1>=ops.size()) throw new IllegalArgumentException("nonterminal last instruction: " + cls.name + "." + method.name);
                edge(edges,i,i+1);
            }
        }
        // Preserve original exception table as half-open protected intervals.
        // Every observed in-method handler transfer can be checked against it.
        List<String> handlers = new ArrayList<>();
        Map<LabelNode,LabelNode> trampolines=new LinkedHashMap<>();
        Map<LabelNode,Integer> destinations=new IdentityHashMap<>();
        for(TryCatchBlockNode t:method.tryCatchBlocks) {
            int start=labelIndex(t.start,ops,index), end=labelIndex(t.end,ops,index), dest=target(t.handler,ops,index);
            handlers.add("{\"start\":"+start+",\"end\":"+end+",\"handler\":"+dest+",\"type\":"+json(t.type)+"}");
            LabelNode original=t.handler;
            trampolines.computeIfAbsent(original,k->new LabelNode()); destinations.put(original,dest);
            t.handler=trampolines.get(original);
        }
        // Store original instruction identity in a fresh, method-frame-local int.
        // Recursion, reentrant calls and concurrent invocations have independent slots.
        int slot=method.maxLocals; method.maxLocals++;
        InsnList init=new InsnList(); number(init,ENTRY); init.add(new VarInsnNode(Opcodes.ISTORE,slot));
        method.instructions.insert(init); // before original first label; loops do not reset it
        for(int i=0;i<ops.size();i++) {
            AbstractInsnNode n=ops.get(i); InsnList probe=new InsnList();
            call(probe,"step",mid,slot,i); number(probe,i); probe.add(new VarInsnNode(Opcodes.ISTORE,slot));
            if(isReturn(n.getOpcode())) call(probe,"step",mid,slot,NORMAL_EXIT);
            if (n.getOpcode()==Opcodes.IALOAD || n.getOpcode()==Opcodes.IASTORE) {
                // Preserve array and value while recording the actual index.
                boolean store=n.getOpcode()==Opcodes.IASTORE;
                if(store) probe.add(new InsnNode(Opcodes.SWAP));
                probe.add(new InsnNode(Opcodes.DUP));
                probe.add(new MethodInsnNode(Opcodes.INVOKESTATIC, REC, "index", "(I)V", false));
                if(store) probe.add(new InsnNode(Opcodes.SWAP));
            }
            method.instructions.insertBefore(n,probe);
        }
        // Exception handler edges require trampolines, not ordinary target probes:
        // the same original handler label can also be approached by normal flow.
        // The Throwable already on the stack is preserved by the static call.
        for(Map.Entry<LabelNode,LabelNode> e:trampolines.entrySet()) {
            InsnList p=new InsnList(); p.add(e.getValue());
            call(p,"handler",mid,slot,destinations.get(e.getKey()));
            number(p,HANDLER_ENTRY); p.add(new VarInsnNode(Opcodes.ISTORE,slot));
            p.add(new JumpInsnNode(Opcodes.GOTO,e.getKey())); method.instructions.add(p);
        }
        // Original code only; synthetic probes aren't part of the static denominator.
        List<String> calls=new ArrayList<>();
        for(AbstractInsnNode n:ops) {
            if(n instanceof MethodInsnNode call)
                calls.add(json(call.owner+"#"+call.name+"#"+call.desc));
            else calls.add("null");
        }
        manifest.write("{\"method_id\":"+mid+",\"class\":"+json(cls.name)+",\"name\":"+json(method.name)
                +",\"descriptor\":"+json(method.desc)+",\"source\":"+json(cls.sourceFile)+",\"class_sha256\":"+json(digest)
                +",\"calls\":"+calls+",\"synthetic\":"+((method.access & Opcodes.ACC_SYNTHETIC)!=0)+",\"access\":"+method.access+",\"locals\":"+locals+",\"lines\":"+lines+",\"opcodes\":"+opcodes
                +",\"normal_edges\":["+String.join(",",edges)+"],\"handler_regions\":["+String.join(",",handlers)+"]}\n");
    }
    byte[] rewrite(byte[] original) throws Exception {
        ClassReader reader=new ClassReader(original); ClassNode cls=new ClassNode(Opcodes.ASM8);
        reader.accept(cls,ClassReader.EXPAND_FRAMES);
        if(cls.name.equals("module-info")) return original;
        if(cls.name.startsWith("cfgcov/")) throw new IllegalArgumentException("Input contains instrumentation runtime: " + cls.name);
        String digest=hash(original);
        String selected=System.getProperty("cfg.select");
        if (selected==null) {
            for(MethodNode m:cls.methods) instrumentMethod(cls,m,digest);
        } else {
            Set<String> seen=new HashSet<>();
            Queue<String> todo=new ArrayDeque<>();
            todo.add(selected);
            while(!todo.isEmpty()) {
                String key=todo.remove();
                if(!seen.add(key)) continue;
                for(MethodNode m:cls.methods) {
                    if(!key.equals(cls.name+"#"+m.name+"#"+m.desc)) continue;
                    for(AbstractInsnNode n:m.instructions.toArray())
                        if(n instanceof MethodInsnNode call && n.getOpcode()==Opcodes.INVOKESTATIC && call.owner.equals(cls.name))
                            todo.add(call.owner+"#"+call.name+"#"+call.desc);
                    instrumentMethod(cls,m,digest);
                }
            }
        }
        ClassWriter writer=new ApplicationClassWriter(reader,ClassWriter.COMPUTE_FRAMES|ClassWriter.COMPUTE_MAXS);
        cls.accept(writer); return writer.toByteArray();
    }
    public static void main(String[] args) throws Exception {
        if(args.length!=3) throw new IllegalArgumentException("INPUT_CLASSES OUTPUT_CLASSES MANIFEST_JSONL");
        Path input=Paths.get(args[0]).toRealPath(), output=Paths.get(args[1]).toAbsolutePath().normalize(), file=Paths.get(args[2]).toAbsolutePath().normalize();
        if(output.startsWith(input)||input.startsWith(output)||file.startsWith(input)||file.startsWith(output))
            throw new IllegalArgumentException("input and output must be separate; manifest must be outside both");
        if(Files.exists(output)) throw new IllegalArgumentException("Use a fresh output directory: "+output);
        if(Files.exists(file)) throw new IllegalArgumentException("Use a fresh manifest path: "+file);
        Files.createDirectories(output); Files.createDirectories(file.getParent());
        List<Path> paths;
        try(Stream<Path> stream=Files.walk(input)) { paths=stream.filter(Files::isRegularFile).sorted().collect(Collectors.toList()); }
        int classes=0;
        try(BufferedWriter w=Files.newBufferedWriter(file,StandardCharsets.UTF_8)) {
            EdgeInstrumenter tool=new EdgeInstrumenter(w);
            for(Path f:paths) {
                String selected = System.getProperty("cfg.select");
                if (selected != null && !input.relativize(f).toString().replace(java.io.File.separatorChar,'/').equals(selected.split("#")[0]+".class")) continue;
                Path dest=output.resolve(input.relativize(f)); Files.createDirectories(dest.getParent());
                if(f.toString().endsWith(".class")) { Files.write(dest,tool.rewrite(Files.readAllBytes(f))); classes++; }
                else Files.copy(f,dest);
            }
            w.flush();
            System.out.println("Instrumented classes="+classes+" methods="+(tool.nextMethod-1));
        }
    }
}
