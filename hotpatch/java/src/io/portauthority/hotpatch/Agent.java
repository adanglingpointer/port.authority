package io.portauthority.hotpatch;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarFile;

/**
 * port.authority hot patch agent.
 *
 * Loaded into a running JVM through the JDK's own attach mechanism. It replaces the body of one named
 * method (class, method name and JVM descriptor) with either "throw SecurityException" or "return the
 * default value" (null, 0, false, nothing). Nothing else in the class changes. Removing the patch
 * retransforms the class without it, which restores the original bytecode the JVM kept.
 *
 * Classes loaded later (and copies in other class loaders) are patched as they load. The patch lives
 * only as long as the JVM; port.authority re-applies it to new JVMs.
 *
 * "observe" changes nothing a caller can see: it puts a call counter in front of the method's own code,
 * so that port.authority can tell whether a running application ever calls the method before it decides
 * to replace it. The counter class is only used where the observed class can certainly reach it; where
 * it cannot (an isolating class loader, a named module) the class is left alone and reported as skipped.
 *
 * Arguments: spec=PATH;status=PATH. Spec lines: op|id|class|method|descriptor|action|message
 * with op = apply, observe, remove or check; class in dotted form; action = throw or return_default.
 */
public final class Agent {
    static final Map<String, Patch> PATCHES = Collections.synchronizedMap(new LinkedHashMap<String, Patch>());
    static Instrumentation inst;
    static boolean registered;
    static final String HITS = "io.portauthority.hotpatch.Hits";
    static Class<?> hits;          // the counter class as the bootstrap loader defined it; null: not available
    static String hitsProblem;
    static final int MAX_SLOTS = 256;   // as Hits.SLOTS (not referenced here: Hits must not load before ensureHits)
    static final BitSet SLOTS = new BitSet(MAX_SLOTS);

    static final class Patch {
        final String id, className, internalName, method, descriptor, action, message;
        int patchedClasses;
        final List<String> errors = new ArrayList<String>();
        String state = "pending";
        boolean observing;   // count calls, change nothing else
        int slot = -1;
        int skipped;         // loaded copies of the class that cannot reach the counter and were left alone

        Patch(String id, String className, String method, String descriptor, String action, String message) {
            this.id = id;
            this.className = className;
            this.internalName = className.replace('.', '/');
            this.method = method;
            this.descriptor = descriptor;
            this.action = action;
            this.message = message;
        }
    }

    public static void premain(String args, Instrumentation i) {
        agentmain(args, i);
    }

    public static synchronized void agentmain(String args, Instrumentation i) {
        if (inst == null) {
            inst = i;
        }
        String spec = null, status = null;
        for (String part : (args == null ? "" : args).split(";")) {
            if (part.startsWith("spec=")) spec = part.substring(5);
            if (part.startsWith("status=")) status = part.substring(7);
        }
        List<String> out = new ArrayList<String>();
        try {
            if (!inst.isRetransformClassesSupported()) {
                out.add("*|error|0|this JVM cannot retransform classes");
            } else {
                if (!registered) {
                    inst.addTransformer(new Transformer(), true);
                    registered = true;
                }
                for (String line : Files.readAllLines(new File(spec).toPath(), StandardCharsets.UTF_8)) {
                    if (line.trim().isEmpty()) continue;
                    out.add(handle(line.split("\\|", -1)));
                }
            }
        } catch (Throwable t) {
            out.add("*|error|0|" + clean(String.valueOf(t)));
        }
        if (status != null) {
            writeStatus(status, out);
        }
    }

    static String handle(String[] f) {
        if (f.length < 7) return "?|error|0|bad spec line";
        String op = f[0], id = f[1];
        Patch p = new Patch(id, f[2], f[3], f[4], f[5], f[6]);
        if (!p.action.equals("throw") && !p.action.equals("return_default")) {
            return id + "|error|0|unknown action " + p.action;
        }
        List<Class<?>> loaded = loadedClasses(p.className);
        if (op.equals("check")) {
            if (loaded.isEmpty()) return id + "|not loaded|0|" + p.className + " is not loaded in this JVM (yet)";
            for (Class<?> c : loaded) {
                if (!hasMethod(c, p.method, p.descriptor)) {
                    return id + "|error|" + loaded.size() + "|" + p.className + " has no method " + p.method + p.descriptor;
                }
            }
            return id + "|found|" + loaded.size() + "|" + p.className + "." + p.method + " is present; nothing was changed";
        }
        if (op.equals("remove")) {
            Patch old = PATCHES.remove(id);
            if (old == null) return id + "|removed|0|was not applied";
            retransform(loadedClasses(old.className), old);
            freeSlot(old);
            System.err.println("port.authority hotpatch " + id + " removed from " + old.className + "." + old.method);
            return id + "|removed|" + loaded.size() + "|original bytecode restored";
        }
        if (op.equals("observe")) return observe(id, p, loaded);
        if (!op.equals("apply")) return id + "|error|0|unknown op " + op;
        Patch existing = PATCHES.get(id);
        if (existing != null && existing.observing) {   // observed long enough: the counter goes, the patch comes
            PATCHES.remove(id);
            retransform(loadedClasses(existing.className), existing);
            freeSlot(existing);
            existing = null;
        }
        if (existing != null && existing.state.equals("applied")) {
            return id + "|applied|" + existing.patchedClasses + "|already applied";
        }
        for (Class<?> c : loaded) {
            if (!hasMethod(c, p.method, p.descriptor)) {
                return id + "|error|" + loaded.size() + "|" + p.className + " has no method " + p.method + p.descriptor
                        + "; nothing was changed";
            }
        }
        PATCHES.put(id, p);
        if (loaded.isEmpty()) {
            p.state = "waiting";
            return id + "|waiting|0|" + p.className + " is not loaded yet; it will be patched when it loads";
        }
        p.patchedClasses = 0;
        retransform(loaded, p);
        if (!p.errors.isEmpty()) {
            PATCHES.remove(id);
            retransform(loaded, p);
            return id + "|error|" + p.patchedClasses + "|" + clean(p.errors.get(0)) + "; rolled back";
        }
        p.state = "applied";
        System.err.println("port.authority hotpatch " + id + " applied to " + p.className + "." + p.method + p.descriptor
                + " (" + p.action + ", " + p.patchedClasses + " class(es))");
        return id + "|applied|" + p.patchedClasses + "|" + p.className + "." + p.method + " now " + p.action;
    }

    /** Start (or report on) counting the calls of a method. Nothing about the method's behaviour changes. */
    static String observe(String id, Patch fresh, List<Class<?>> loaded) {
        Patch p = PATCHES.get(id);
        if (p != null && !p.observing) {
            return id + "|applied|" + p.patchedClasses + "|already applied";
        }
        if (p == null) {
            String problem = ensureHits();
            if (problem != null) return id + "|error|0|cannot observe: " + clean(problem);
            for (Class<?> c : loaded) {
                if (!hasMethod(c, fresh.method, fresh.descriptor)) {
                    return id + "|error|" + loaded.size() + "|" + fresh.className + " has no method " + fresh.method
                            + fresh.descriptor + "; nothing was changed";
                }
            }
            synchronized (SLOTS) {
                fresh.slot = SLOTS.nextClearBit(0);
                if (fresh.slot >= MAX_SLOTS) return id + "|error|0|cannot observe: too many observed methods";
                SLOTS.set(fresh.slot);
            }
            Hits.reset(fresh.slot);
            fresh.observing = true;
            fresh.state = "observing";
            p = fresh;
            PATCHES.put(id, p);
        }
        // every pass: copies of the class that were loaded since the last one get their counter now
        List<Class<?>> reachable = new ArrayList<Class<?>>();
        p.skipped = 0;
        for (Class<?> c : loaded) {
            if (canReachHits(c.getClassLoader(), c)) reachable.add(c); else p.skipped++;
        }
        if (reachable.size() != p.patchedClasses) {
            p.errors.clear();
            p.patchedClasses = 0;
            retransform(reachable, p);
            if (!p.errors.isEmpty()) {
                String why = clean(p.errors.get(0));
                PATCHES.remove(id);
                retransform(reachable, p);
                freeSlot(p);
                return id + "|error|0|cannot observe: " + why + "; nothing was changed";
            }
        }
        long calls = Hits.get(p.slot);
        if (loaded.isEmpty()) {
            return id + "|observing|0|calls=0 skipped=0 " + p.className + " is not loaded (so nothing calls it)";
        }
        if (reachable.isEmpty()) {
            PATCHES.remove(id);
            freeSlot(p);
            return id + "|error|0|cannot observe: " + p.className + " cannot reach the counter from its class loader"
                    + " or module; nothing was changed";
        }
        return id + "|observing|" + p.patchedClasses + "|calls=" + calls + " skipped=" + p.skipped;
    }

    static void freeSlot(Patch p) {
        if (p.slot >= 0) {
            synchronized (SLOTS) { SLOTS.clear(p.slot); }
            p.slot = -1;
        }
    }

    /**
     * Make the counter class loadable by the bootstrap loader, so that every class loader that asks its
     * parent first can find it. Returns null when that worked, else the reason.
     *
     * Only the counter goes there: it sits in a small jar of its own inside the agent's jar, which is
     * copied to a temporary file and added to the bootstrap search path. (Adding the agent's whole jar
     * would make the bootstrap loader define the agent's not-yet-loaded classes too, in a different
     * run-time package from the ones the application loader already defined, and they could no longer
     * call each other.)
     */
    static synchronized String ensureHits() {
        if (hits != null) return null;
        if (hitsProblem != null) return hitsProblem;
        try {
            java.io.InputStream in = Agent.class.getResourceAsStream("/pa-hits.jar");
            if (in == null) {
                hitsProblem = "the agent jar has no pa-hits.jar";
                return hitsProblem;
            }
            File tmp = File.createTempFile("pa-hits", ".jar");
            tmp.deleteOnExit();
            FileOutputStream fo = new FileOutputStream(tmp);
            try {
                byte[] buf = new byte[4096];
                for (int n; (n = in.read(buf)) > 0; ) fo.write(buf, 0, n);
            } finally {
                fo.close();
                in.close();
            }
            inst.appendToBootstrapClassLoaderSearch(new JarFile(tmp));
            Class<?> c = Class.forName(HITS, true, null);
            if (c.getClassLoader() != null || Hits.class != c) {
                hitsProblem = "the counter class was not loaded by the bootstrap loader";
                return hitsProblem;
            }
            hits = c;
            return null;
        } catch (Throwable t) {
            hitsProblem = String.valueOf(t);
            return hitsProblem;
        }
    }

    /**
     * Can code in this class call the counter? Only then is a call to it put into the class: a class
     * that cannot resolve it would fail with NoClassDefFoundError or IllegalAccessError the first time the
     * observed method ran, and observing must never be what breaks the application.
     */
    static boolean canReachHits(ClassLoader loader, Class<?> c) {
        if (hits == null) return false;
        try {
            if (loader != null && Class.forName(HITS, false, loader) != hits) return false;
        } catch (Throwable t) {
            return false;
        }
        if (c != null) {
            try {   // Java 9+: a class in a named module does not read the unnamed module the counter is in
                Object module = Class.class.getMethod("getModule").invoke(c);
                if (Boolean.TRUE.equals(module.getClass().getMethod("isNamed").invoke(module))) return false;
            } catch (NoSuchMethodException e) {
                // Java 8: no modules
            } catch (Throwable t) {
                return false;
            }
        }
        return true;
    }

    static void retransform(List<Class<?>> classes, Patch p) {
        for (Class<?> c : classes) {
            if (!inst.isModifiableClass(c)) {
                p.errors.add(c.getName() + " cannot be modified");
                continue;
            }
            try {
                inst.retransformClasses(c);
            } catch (Throwable t) {
                p.errors.add(String.valueOf(t));
            }
        }
    }

    static List<Class<?>> loadedClasses(String name) {
        List<Class<?>> out = new ArrayList<Class<?>>();
        for (Class<?> c : inst.getAllLoadedClasses()) {
            if (c.getName().equals(name)) out.add(c);
        }
        return out;
    }

    static boolean hasMethod(Class<?> c, String name, String descriptor) {
        try {
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals(name) && descriptor(m).equals(descriptor)) return true;
            }
        } catch (Throwable t) {
            return true; // cannot inspect: let the bytecode transformer decide
        }
        return false;
    }

    static String descriptor(Method m) {
        StringBuilder sb = new StringBuilder("(");
        for (Class<?> t : m.getParameterTypes()) sb.append(typeDescriptor(t));
        return sb.append(')').append(typeDescriptor(m.getReturnType())).toString();
    }

    static String typeDescriptor(Class<?> t) {
        if (t.isArray()) return t.getName().replace('.', '/');
        if (t == void.class) return "V";
        if (t == boolean.class) return "Z";
        if (t == byte.class) return "B";
        if (t == char.class) return "C";
        if (t == short.class) return "S";
        if (t == int.class) return "I";
        if (t == long.class) return "J";
        if (t == float.class) return "F";
        if (t == double.class) return "D";
        return "L" + t.getName().replace('.', '/') + ";";
    }

    static String clean(String s) {
        return s.replace('\n', ' ').replace('|', '/');
    }

    static void writeStatus(String path, List<String> lines) {
        File f = new File(path);
        File tmp = new File(path + ".tmp");
        try {
            Writer w = new OutputStreamWriter(new FileOutputStream(tmp), StandardCharsets.UTF_8);
            try {
                for (String l : lines) w.write(l + "\n");
                synchronized (PATCHES) {
                    for (Patch p : PATCHES.values()) {
                        w.write("#" + p.id + "|" + p.state + "|" + p.patchedClasses + "\n");
                    }
                }
            } finally {
                w.close();
            }
            if (!tmp.renameTo(f)) {
                f.delete();
                tmp.renameTo(f);
            }
        } catch (IOException e) {
            System.err.println("port.authority hotpatch: cannot write status: " + e);
        }
    }

    static final class Transformer implements ClassFileTransformer {
        public byte[] transform(ClassLoader loader, String name, Class<?> redefined, ProtectionDomain pd, byte[] bytes) {
            if (name == null) return null;
            List<Patch> matches = new ArrayList<Patch>();
            synchronized (PATCHES) {
                for (Patch p : PATCHES.values()) {
                    if (p.internalName.equals(name)) matches.add(p);
                }
            }
            if (matches.isEmpty()) return null;
            byte[] out = bytes;
            for (Patch match : matches) {  // several patches on one class: applied one after the other
                try {
                    if (match.observing) {
                        // only classes that are already loaded and were checked: a class being defined right
                        // now has no Class object to check; it gets its counter on port.authority's next pass
                        if (redefined == null || !canReachHits(loader, redefined)) continue;
                        out = ClassPatcher.observe(out, match.method, match.descriptor, match.slot);
                        match.patchedClasses++;
                        continue;
                    }
                    out = ClassPatcher.patch(out, match.method, match.descriptor, match.action,
                            "port.authority hotpatch " + match.id + ": " + match.message);
                    match.patchedClasses++;
                    if (redefined == null) {
                        match.state = "applied";
                        System.err.println("port.authority hotpatch " + match.id + " applied to " + name.replace('/', '.')
                                + " as it loaded");
                    }
                } catch (Throwable t) {
                    match.errors.add(String.valueOf(t));
                }
            }
            return out == bytes ? null : out;
        }
    }

    /** Minimal class-file rewriter: replaces one method's Code attribute; everything else is copied. */
    static final class ClassPatcher {
        static final int PREFIX = 8;   // sipush slot; invokestatic Hits.hit(I)V; nop; nop  (a multiple of 4: see observe)

        static byte[] patch(byte[] in, String method, String descriptor, String action, String message) throws IOException {
            return rewrite(in, method, descriptor, action, message, -1);
        }

        /**
         * Put a call to Hits.hit(slot) in front of the method's code and leave the rest as it is.
         *
         * Everything that names a position in the code moves by PREFIX bytes: the exception table, line and
         * local variable tables, and the stack map frames. Branches are relative and need no change; the
         * prefix is a multiple of four bytes so that the padding of tableswitch and lookupswitch stays right.
         * Anything this rewriter does not fully understand (type annotations on code, unknown attributes,
         * a method near the size limit) is refused, and the class stays as it was.
         */
        static byte[] observe(byte[] in, String method, String descriptor, int slot) throws IOException {
            if (slot < 0 || slot > 32767) throw new IOException("bad slot");
            return rewrite(in, method, descriptor, "observe", "", slot);
        }

        static byte[] rewrite(byte[] in, String method, String descriptor, String action, String message, int slot)
                throws IOException {
            Reader r = new Reader(in);
            ByteArrayOutputStream bos = new ByteArrayOutputStream(in.length + 256);
            DataOutputStream out = new DataOutputStream(bos);
            if (r.u4() != 0xCAFEBABEL) throw new IOException("not a class file");
            int minor = r.u2(), major = r.u2();
            int cpCount = r.u2();
            int cpStart = r.pos;
            String[] utf8 = new String[cpCount];
            for (int i = 1; i < cpCount; i++) {
                int tag = r.u1();
                switch (tag) {
                    case 1: { int len = r.u2(); utf8[i] = new String(in, r.pos, len, StandardCharsets.UTF_8); r.pos += len; break; }
                    case 3: case 4: r.pos += 4; break;
                    case 5: case 6: r.pos += 8; i++; break;
                    case 7: case 8: case 16: case 19: case 20: r.pos += 2; break;
                    case 9: case 10: case 11: case 12: case 17: case 18: r.pos += 4; break;
                    case 15: r.pos += 3; break;
                    default: throw new IOException("unknown constant pool tag " + tag);
                }
            }
            int cpEnd = r.pos;
            // new constants, appended at the end of the pool
            ByteArrayOutputStream extra = new ByteArrayOutputStream();
            DataOutputStream ex = new DataOutputStream(extra);
            int next = cpCount;
            int exClassName = next++; ex.writeByte(1); ex.writeUTF("java/lang/SecurityException");
            int exClass = next++; ex.writeByte(7); ex.writeShort(exClassName);
            int initName = next++; ex.writeByte(1); ex.writeUTF("<init>");
            int initDesc = next++; ex.writeByte(1); ex.writeUTF("(Ljava/lang/String;)V");
            int nat = next++; ex.writeByte(12); ex.writeShort(initName); ex.writeShort(initDesc);
            int mref = next++; ex.writeByte(10); ex.writeShort(exClass); ex.writeShort(nat);
            int msgUtf = next++; ex.writeByte(1); ex.writeUTF(message.length() > 500 ? message.substring(0, 500) : message);
            int msgStr = next++; ex.writeByte(8); ex.writeShort(msgUtf);
            int hitsName = next++; ex.writeByte(1); ex.writeUTF("io/portauthority/hotpatch/Hits");
            int hitsClass = next++; ex.writeByte(7); ex.writeShort(hitsName);
            int hitName = next++; ex.writeByte(1); ex.writeUTF("hit");
            int hitDesc = next++; ex.writeByte(1); ex.writeUTF("(I)V");
            int hitNat = next++; ex.writeByte(12); ex.writeShort(hitName); ex.writeShort(hitDesc);
            int hitRef = next++; ex.writeByte(10); ex.writeShort(hitsClass); ex.writeShort(hitNat);
            if (next > 0xFFFF) throw new IOException("constant pool full");

            out.writeInt(0xCAFEBABE);
            out.writeShort(minor);
            out.writeShort(major);
            out.writeShort(next);
            out.write(in, cpStart, cpEnd - cpStart);
            out.write(extra.toByteArray());

            int headerStart = r.pos;
            r.pos += 6; // access, this, super
            int ifaces = r.u2();
            r.pos += 2 * ifaces;
            int fields = r.u2();
            for (int i = 0; i < fields; i++) { r.pos += 6; skipAttributes(r); }
            out.write(in, headerStart, r.pos - headerStart);

            int methods = r.u2();
            out.writeShort(methods);
            boolean found = false;
            for (int i = 0; i < methods; i++) {
                int mStart = r.pos;
                int access = r.u2(), nameIdx = r.u2(), descIdx = r.u2();
                int attrs = r.u2();
                boolean target = method.equals(utf8[nameIdx]) && descriptor.equals(utf8[descIdx]);
                if (!target) {
                    for (int a = 0; a < attrs; a++) { r.pos += 2; int len = (int) r.u4(); r.pos += len; }
                    out.write(in, mStart, r.pos - mStart);
                    continue;
                }
                if ((access & 0x0500) != 0) throw new IOException(method + " is abstract or native");
                found = true;
                out.writeShort(access); out.writeShort(nameIdx); out.writeShort(descIdx); out.writeShort(attrs);
                for (int a = 0; a < attrs; a++) {
                    int aName = r.u2();
                    int len = (int) r.u4();
                    if (!"Code".equals(utf8[aName])) {
                        out.writeShort(aName); out.writeInt(len); out.write(in, r.pos, len);
                        r.pos += len;
                        continue;
                    }
                    if (slot >= 0) {
                        byte[] counted = prepend(in, r.pos, utf8, hitRef, slot);
                        r.pos += len;
                        out.writeShort(aName);
                        out.writeInt(counted.length);
                        out.write(counted);
                        continue;
                    }
                    int maxLocals = ((in[r.pos + 2] & 0xff) << 8) | (in[r.pos + 3] & 0xff);
                    r.pos += len;
                    byte[] code = body(action, descriptor, exClass, mref, msgStr);
                    out.writeShort(aName);
                    out.writeInt(2 + 2 + 4 + code.length + 2 + 2);
                    out.writeShort(3);          // max_stack
                    out.writeShort(maxLocals);  // unchanged: the arguments still occupy their slots
                    out.writeInt(code.length);
                    out.write(code);
                    out.writeShort(0);          // no exception handlers
                    out.writeShort(0);          // no attributes: straight-line code needs no stack map frames
                }
            }
            if (!found) throw new IOException("method " + method + descriptor + " not found");
            out.write(in, r.pos, in.length - r.pos); // class attributes
            out.flush();
            return bos.toByteArray();
        }

        /** The Code attribute at pos, with the counter call in front. */
        static byte[] prepend(byte[] in, int pos, String[] utf8, int hitRef, int slot) throws IOException {
            Reader r = new Reader(in);
            r.pos = pos;
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream o = new DataOutputStream(bos);
            int maxStack = r.u2(), maxLocals = r.u2();
            long codeLen = r.u4();
            if (codeLen + PREFIX > 65535) throw new IOException("the method is too large to observe");
            o.writeShort(Math.max(maxStack, 1));
            o.writeShort(maxLocals);
            o.writeInt((int) codeLen + PREFIX);
            o.writeByte(0x11); o.writeShort(slot);       // sipush slot
            o.writeByte(0xb8); o.writeShort(hitRef);     // invokestatic Hits.hit(I)V
            o.writeByte(0); o.writeByte(0);              // nop nop
            o.write(in, r.pos, (int) codeLen);
            r.pos += codeLen;
            int handlers = r.u2();
            o.writeShort(handlers);
            for (int i = 0; i < handlers; i++) {
                o.writeShort(r.u2() + PREFIX); o.writeShort(r.u2() + PREFIX); o.writeShort(r.u2() + PREFIX);
                o.writeShort(r.u2());
            }
            int attrs = r.u2();
            o.writeShort(attrs);
            for (int a = 0; a < attrs; a++) {
                int nameIdx = r.u2();
                int len = (int) r.u4();
                String name = utf8[nameIdx];
                int end = r.pos + len;
                o.writeShort(nameIdx);
                if ("LineNumberTable".equals(name)) {
                    o.writeInt(len);
                    int n = r.u2(); o.writeShort(n);
                    for (int i = 0; i < n; i++) { int pc = r.u2(); o.writeShort(pc == 0 ? 0 : pc + PREFIX); o.writeShort(r.u2()); }
                } else if ("LocalVariableTable".equals(name) || "LocalVariableTypeTable".equals(name)) {
                    o.writeInt(len);
                    int n = r.u2(); o.writeShort(n);
                    for (int i = 0; i < n; i++) {
                        int pc = r.u2(), length = r.u2();
                        if (pc == 0) { o.writeShort(0); o.writeShort(length + PREFIX); }   // a parameter: also covers the prefix
                        else { o.writeShort(pc + PREFIX); o.writeShort(length); }
                        o.writeShort(r.u2()); o.writeShort(r.u2()); o.writeShort(r.u2());
                    }
                } else if ("StackMapTable".equals(name)) {
                    byte[] frames = shiftFrames(r);
                    o.writeInt(frames.length);
                    o.write(frames);
                } else {
                    throw new IOException("cannot observe a method whose code has a " + name + " attribute");
                }
                if (r.pos != end) throw new IOException("malformed " + name + " attribute");
            }
            o.flush();
            return bos.toByteArray();
        }

        /**
         * The stack map frames for code that moved by PREFIX bytes.
         *
         * Frames give their position as a distance from the frame before, so only the first one changes.
         * A frame "same as at method entry" is added at the old first instruction (now at PREFIX): that is
         * exactly the state there, and a loop that jumps back to the method's first instruction needs it.
         * Positions inside "uninitialized" entries (where the matching `new` is) move as well.
         */
        static byte[] shiftFrames(Reader r) throws IOException {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream o = new DataOutputStream(bos);
            int n = r.u2();
            if (n == 0) { o.writeShort(0); o.flush(); return bos.toByteArray(); }
            int firstTag = in(r, 0);
            int firstDelta = firstTag <= 63 ? firstTag : firstTag <= 127 ? firstTag - 64 : -1;
            if (firstDelta < 0) firstDelta = ((r.b[r.pos + 1] & 0xff) << 8) | (r.b[r.pos + 2] & 0xff);
            boolean insert = firstDelta > 0;         // delta 0: the first frame already sits on the old first instruction
            if (insert && n == 65535) throw new IOException("too many stack map frames");
            o.writeShort(insert ? n + 1 : n);
            if (insert) o.writeByte(PREFIX);         // same_frame at offset PREFIX
            for (int i = 0; i < n; i++) {
                int tag = r.u1();
                int shift = i == 0 ? (insert ? -1 : PREFIX) : 0;   // after an inserted frame at PREFIX: (d + PREFIX) - PREFIX - 1
                if (tag <= 63) {
                    o.writeByte(tag + shift);
                } else if (tag <= 127) {
                    o.writeByte(tag + shift);
                    type(r, o);
                } else if (tag < 247) {
                    throw new IOException("unknown stack map frame type " + tag);
                } else {
                    o.writeByte(tag);
                    o.writeShort(r.u2() + shift);
                    if (tag == 247) {
                        type(r, o);
                    } else if (tag >= 252 && tag <= 254) {
                        for (int k = 0; k < tag - 251; k++) type(r, o);
                    } else if (tag == 255) {
                        int locals = r.u2(); o.writeShort(locals);
                        for (int k = 0; k < locals; k++) type(r, o);
                        int stack = r.u2(); o.writeShort(stack);
                        for (int k = 0; k < stack; k++) type(r, o);
                    }
                }
            }
            o.flush();
            return bos.toByteArray();
        }

        static int in(Reader r, int ahead) { return r.b[r.pos + ahead] & 0xff; }

        /** One verification_type_info, copied; the position in an "uninitialized" entry moves by PREFIX. */
        static void type(Reader r, DataOutputStream o) throws IOException {
            int tag = r.u1();
            o.writeByte(tag);
            if (tag == 7) o.writeShort(r.u2());
            else if (tag == 8) o.writeShort(r.u2() + PREFIX);
            else if (tag > 8) throw new IOException("unknown verification type " + tag);
        }

        static byte[] body(String action, String descriptor, int exClass, int mref, int msgStr) {
            if (action.equals("throw")) {
                return new byte[] {(byte) 0xbb, (byte) (exClass >> 8), (byte) exClass, 0x59,
                        0x13, (byte) (msgStr >> 8), (byte) msgStr,
                        (byte) 0xb7, (byte) (mref >> 8), (byte) mref, (byte) 0xbf};
            }
            char ret = descriptor.charAt(descriptor.indexOf(')') + 1);
            switch (ret) {
                case 'V': return new byte[] {(byte) 0xb1};
                case 'Z': case 'B': case 'C': case 'S': case 'I': return new byte[] {0x03, (byte) 0xac};
                case 'J': return new byte[] {0x09, (byte) 0xad};
                case 'F': return new byte[] {0x0b, (byte) 0xae};
                case 'D': return new byte[] {0x0e, (byte) 0xaf};
                default: return new byte[] {0x01, (byte) 0xb0};
            }
        }

        static void skipAttributes(Reader r) {
            int n = r.u2();
            for (int i = 0; i < n; i++) { r.pos += 2; int len = (int) r.u4(); r.pos += len; }
        }
    }

    static final class Reader {
        final byte[] b;
        int pos;
        Reader(byte[] b) { this.b = b; }
        int u1() { return b[pos++] & 0xff; }
        int u2() { int v = ((b[pos] & 0xff) << 8) | (b[pos + 1] & 0xff); pos += 2; return v; }
        long u4() { long v = ((long) (b[pos] & 0xff) << 24) | ((b[pos + 1] & 0xff) << 16) | ((b[pos + 2] & 0xff) << 8) | (b[pos + 3] & 0xff); pos += 4; return v; }
    }
}
