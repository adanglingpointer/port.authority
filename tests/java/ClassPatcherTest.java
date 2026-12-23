import java.io.InputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;

/** Offline test of the hot patch class rewriter: patch bytes, define them in a fresh loader, call. */
public class ClassPatcherTest {
    public static class Target {
        public static String str(String s) { if (s == null) throw new IllegalStateException(); return "orig-" + s; }
        public static int num(int a, long b) { int x = 0; for (int i = 0; i < a; i++) x += i; return x + (int) b; }
        public static long lng() { return 7L; }
        public static double dbl(double d) { return d * 2; }
        public static float flt() { return 1.5f; }
        public static boolean flag() { return true; }
        public static void effect(int[] box) { box[0] = 99; }
        public String inst(String a, String b) { try { return a + b; } catch (RuntimeException e) { return "x"; } }

        // shapes that put the class-file rewriter's position arithmetic to the test when a counter is prepended
        public static int spin(int[] box) { do { box[0]++; } while (box[0] < 5); return box[0]; }      // jumps back to offset 0
        public static String fresh(boolean b) { return new String(b ? "yes" : "no"); }                // `new` across a branch
        public static int dense(int k) { switch (k) { case 0: return 10; case 1: return 11; case 2: return 12; default: return -1; } }
        public static int sparse(int k) { switch (k) { case -50: return 1; case 7: return 2; case 9000: return 3; default: return 0; } }
        public static long mixed(long a, double d, int n) {
            long t = a;
            for (int i = 0; i < n; i++) { if ((i & 1) == 0) t += (long) d; else t -= i; }
            return t;
        }
        public static String guarded(String s) {
            StringBuilder sb = new StringBuilder();
            try {
                if (s == null) throw new IllegalArgumentException("null");
                sb.append(Integer.parseInt(s));
            } catch (NumberFormatException e) {
                sb.append("nan");
            } catch (RuntimeException e) {
                sb.append("bad");
            } finally {
                sb.append("!");
            }
            return sb.toString();
        }
        public synchronized int locked(int a) { synchronized (this) { return a > 0 ? a * 2 : -a; } }
        public static Object boxed(int n) { Object o = n > 3 ? (Object) Integer.valueOf(n) : new int[]{n}; return o instanceof Integer ? o : "arr"; }
        public static void noop() { }
    }

    static byte[] bytes() throws Exception {
        InputStream in = ClassPatcherTest.class.getResourceAsStream("ClassPatcherTest$Target.class");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
        return out.toByteArray();
    }

    static Class<?> define(final byte[] b) {
        return new ClassLoader(null) {
            Class<?> go() { return defineClass("ClassPatcherTest$Target", b, 0, b.length); }
        }.go();
    }

    /** Like define(), but the new class can reach the classes on the test's class path (the call counter). */
    static Class<?> defineReaching(final byte[] b) {
        return new ClassLoader(ClassPatcherTest.class.getClassLoader()) {
            @Override protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (name.equals("ClassPatcherTest$Target")) {
                    Class<?> c = findLoadedClass(name);
                    return c != null ? c : defineClass(name, b, 0, b.length);
                }
                return super.loadClass(name, resolve);
            }
            Class<?> get() { try { return loadClass("ClassPatcherTest$Target", true); } catch (ClassNotFoundException e) { throw new IllegalStateException(e); } }
        }.get();
    }

    static Object call(Class<?> c, String name, Class<?>[] types, Object... args) throws Exception {
        Method m = c.getDeclaredMethod(name, types);
        Object self = java.lang.reflect.Modifier.isStatic(m.getModifiers()) ? null : c.getDeclaredConstructor().newInstance();
        try {
            return m.invoke(self, args);
        } catch (java.lang.reflect.InvocationTargetException e) {
            return e.getCause();
        }
    }

    static int failures = 0;
    static void check(String what, boolean ok) {
        System.out.println((ok ? "ok   " : "FAIL ") + what);
        if (!ok) failures++;
    }

    /**
     * "observe": every method must behave exactly as before, the counter must count each call, and the
     * rewritten class must pass the JVM's own verifier (it is defined by a class loader, so it is verified).
     */
    static void observeTests(Class<?> P, byte[] orig) throws Exception {
        Method observe = P.getDeclaredMethod("observe", byte[].class, String.class, String.class, int.class);
        observe.setAccessible(true);
        Class<?> hits = Class.forName("io.portauthority.hotpatch.Hits");
        Method get = hits.getMethod("get", int.class), reset = hits.getMethod("reset", int.class);
        Object[][] cases = {
            {"str", "(Ljava/lang/String;)Ljava/lang/String;", new Class<?>[]{String.class}, new Object[][]{{"a"}, {null}}},
            {"num", "(IJ)I", new Class<?>[]{int.class, long.class}, new Object[][]{{5, 3L}, {0, 1L}}},
            {"lng", "()J", new Class<?>[]{}, new Object[][]{{}}},
            {"dbl", "(D)D", new Class<?>[]{double.class}, new Object[][]{{2.5}}},
            {"inst", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", new Class<?>[]{String.class, String.class},
                    new Object[][]{{"a", "b"}}},
            {"spin", "([I)I", new Class<?>[]{int[].class}, new Object[][]{{new int[]{0}}, {new int[]{9}}}},
            {"fresh", "(Z)Ljava/lang/String;", new Class<?>[]{boolean.class}, new Object[][]{{true}, {false}}},
            {"dense", "(I)I", new Class<?>[]{int.class}, new Object[][]{{0}, {2}, {77}}},
            {"sparse", "(I)I", new Class<?>[]{int.class}, new Object[][]{{-50}, {9000}, {1}}},
            {"mixed", "(JDI)J", new Class<?>[]{long.class, double.class, int.class}, new Object[][]{{3L, 2.9, 7}, {0L, 0.0, 0}}},
            {"guarded", "(Ljava/lang/String;)Ljava/lang/String;", new Class<?>[]{String.class}, new Object[][]{{"12"}, {"x"}, {null}}},
            {"locked", "(I)I", new Class<?>[]{int.class}, new Object[][]{{4}, {-4}}},
            {"boxed", "(I)Ljava/lang/Object;", new Class<?>[]{int.class}, new Object[][]{{9}, {1}}},
            {"noop", "()V", new Class<?>[]{}, new Object[][]{{}}},
        };
        Class<?> plain = define(orig);
        int slot = 3;
        for (Object[] c : cases) {
            String name = (String) c[0];
            byte[] b;
            try {
                b = (byte[]) observe.invoke(null, orig, name, c[1], slot);
            } catch (java.lang.reflect.InvocationTargetException e) {
                check("observe " + name + ": " + e.getCause(), false);
                continue;
            }
            reset.invoke(null, slot);
            boolean same = true;
            int calls = 0;
            Object got = null;
            try {
                Class<?> counted = defineReaching(b);
                for (Object[] args : (Object[][]) c[3]) {
                    Object[] forPlain = args.clone(), forCounted = args.clone();
                    for (int i = 0; i < args.length; i++) {          // arrays are changed by the call: one copy each
                        if (args[i] instanceof int[]) { forPlain[i] = ((int[]) args[i]).clone(); forCounted[i] = ((int[]) args[i]).clone(); }
                    }
                    Object want = call(plain, name, (Class<?>[]) c[2], forPlain);
                    got = call(counted, name, (Class<?>[]) c[2], forCounted);
                    calls++;
                    same &= want == null ? got == null
                            : want instanceof Throwable ? got != null && got.getClass() == want.getClass() : want.equals(got);
                }
            } catch (Throwable t) {                                  // VerifyError, ClassFormatError, NoClassDefFoundError ...
                check("observe " + name + " loads and runs: " + t, false);
                continue;
            }
            long counted = (Long) get.invoke(null, slot);
            check("observe " + name + ": same results, " + counted + " of " + calls + " calls counted", same && counted == calls);
        }
        // a counter next to a replaced method in the same class, and counting two methods of one class
        byte[] two = (byte[]) observe.invoke(null, observe.invoke(null, orig, "dense", "(I)I", 5), "sparse", "(I)I", 6);
        reset.invoke(null, 5); reset.invoke(null, 6);
        Class<?> both = defineReaching(two);
        call(both, "dense", new Class<?>[]{int.class}, 1); call(both, "sparse", new Class<?>[]{int.class}, 7);
        call(both, "sparse", new Class<?>[]{int.class}, 7);
        check("two observed methods count separately", (Long) get.invoke(null, 5) == 1 && (Long) get.invoke(null, 6) == 2);
        try {
            observe.invoke(null, orig, "missing", "()V", 1);
            check("observe: missing method is refused", false);
        } catch (java.lang.reflect.InvocationTargetException e) {
            check("observe: missing method is refused", String.valueOf(e.getCause().getMessage()).contains("not found"));
        }
    }

    public static void main(String[] a) throws Exception {
        Class<?> P = Class.forName("io.portauthority.hotpatch.Agent$ClassPatcher");
        Method patch = P.getDeclaredMethod("patch", byte[].class, String.class, String.class, String.class, String.class);
        patch.setAccessible(true);
        byte[] orig = bytes();
        Object[][] cases = {
            {"str", "(Ljava/lang/String;)Ljava/lang/String;", "return_default", new Class<?>[]{String.class}, new Object[]{"a"}, null},
            {"num", "(IJ)I", "return_default", new Class<?>[]{int.class, long.class}, new Object[]{5, 3L}, 0},
            {"lng", "()J", "return_default", new Class<?>[]{}, new Object[]{}, 0L},
            {"dbl", "(D)D", "return_default", new Class<?>[]{double.class}, new Object[]{2.0}, 0.0},
            {"flt", "()F", "return_default", new Class<?>[]{}, new Object[]{}, 0.0f},
            {"flag", "()Z", "return_default", new Class<?>[]{}, new Object[]{}, false},
            {"inst", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", "return_default",
                    new Class<?>[]{String.class, String.class}, new Object[]{"a", "b"}, null},
        };
        for (Object[] c : cases) {
            byte[] b = (byte[]) patch.invoke(null, orig, c[0], c[1], c[2], "msg");
            Object r = call(define(b), (String) c[0], (Class<?>[]) c[3], (Object[]) c[4]);
            check(c[0] + " return_default -> " + r, c[5] == null ? r == null : c[5].equals(r));
        }
        int[] box = {1};
        byte[] v = (byte[]) patch.invoke(null, orig, "effect", "([I)V", "return_default", "msg");
        call(define(v), "effect", new Class<?>[]{int[].class}, (Object) box);
        check("void return_default skips the body", box[0] == 1);
        byte[] t = (byte[]) patch.invoke(null, orig, "str", "(Ljava/lang/String;)Ljava/lang/String;", "throw", "port.authority hotpatch x: test");
        Object r = call(define(t), "str", new Class<?>[]{String.class}, "a");
        check("throw -> " + r, r instanceof SecurityException && ((Throwable) r).getMessage().equals("port.authority hotpatch x: test"));
        Class<?> untouched = define(t);
        check("other methods unchanged", Integer.valueOf(13).equals(call(untouched, "num", new Class<?>[]{int.class, long.class}, 5, 3L)));
        byte[] twice = (byte[]) patch.invoke(null, t, "num", "(IJ)I", "return_default", "m2");
        Class<?> both = define(twice);
        check("two patches on one class", call(both, "str", new Class<?>[]{String.class}, "a") instanceof SecurityException
                && Integer.valueOf(0).equals(call(both, "num", new Class<?>[]{int.class, long.class}, 5, 3L)));
        try {
            patch.invoke(null, orig, "missing", "()V", "throw", "m");
            check("missing method is refused", false);
        } catch (java.lang.reflect.InvocationTargetException e) {
            check("missing method is refused: " + e.getCause().getMessage(), e.getCause().getMessage().contains("not found"));
        }
        check("original still works", "orig-a".equals(call(define(orig), "str", new Class<?>[]{String.class}, "a")));
        observeTests(P, orig);
        System.out.println(failures == 0 ? "ALL PASSED" : failures + " FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
