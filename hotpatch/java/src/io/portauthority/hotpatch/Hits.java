package io.portauthority.hotpatch;

import java.util.concurrent.atomic.AtomicLongArray;

/**
 * Call counters for methods that are being observed before a hot patch is applied.
 *
 * An observed method starts with a call to {@link #hit(int)} and is otherwise unchanged. This class is
 * loaded by the bootstrap class loader so that any class can reach it, and it uses nothing but
 * java.util.concurrent: it cannot fail, block or call back into the application.
 */
public final class Hits {
    public static final int SLOTS = 256;
    private static final AtomicLongArray CALLS = new AtomicLongArray(SLOTS);

    private Hits() { }

    public static void hit(int slot) {
        if (slot >= 0 && slot < SLOTS) CALLS.incrementAndGet(slot);
    }

    public static long get(int slot) {
        return slot >= 0 && slot < SLOTS ? CALLS.get(slot) : 0;
    }

    public static void reset(int slot) {
        if (slot >= 0 && slot < SLOTS) CALLS.set(slot, 0);
    }
}
