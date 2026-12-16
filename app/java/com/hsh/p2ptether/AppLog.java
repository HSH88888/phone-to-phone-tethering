package com.hsh.p2ptether;

import java.util.ArrayList;
import java.util.List;

/** 화면에 보여 줄 상태 로그. 마지막 300줄만 남긴다. */
public final class AppLog {
    private static final int MAX = 300;
    private static final List<String> LINES = new ArrayList<>();
    private static int added = 0;

    private AppLog() {}

    public static synchronized void add(String line) {
        if (line == null) {
            return;
        }
        LINES.add(line);
        added++;
        while (LINES.size() > MAX) {
            LINES.remove(0);
        }
    }

    public static synchronized int added() {
        return added;
    }

    public static synchronized String[] snapshot() {
        return LINES.toArray(new String[0]);
    }

    public static synchronized void clear() {
        LINES.clear();
    }
}
