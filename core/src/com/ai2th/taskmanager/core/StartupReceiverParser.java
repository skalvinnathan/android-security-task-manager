package com.ai2th.taskmanager.core;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses Android Startup/Auto-start (`BOOT_COMPLETED` receivers) and User
 * profiles (`pm list users`) to power the Windows-11-style Startup & Users tabs.
 */
public final class StartupReceiverParser {
    private static final Pattern PRIORITY_PATTERN = Pattern.compile("priority=(-?\\d+)");
    private static final Pattern COMPONENT_PATTERN = Pattern.compile("^\\s*([a-zA-Z][a-zA-Z0-9_.]*/[^\\s]+)\\s*$");
    // Example: UserInfo{0:S KALVIN NATHAN:c13} running
    private static final Pattern USER_PATTERN = Pattern.compile(
            "UserInfo\\{(\\d+):([^:}]+):([^}]+)\\}(\\s+running)?"
    );

    public record StartupReceiverInfo(
            String packageName,
            String component,
            int priority,
            boolean isSystemApp
    ) {}

    public record AndroidUserInfo(
            int userId,
            String displayName,
            String flags,
            boolean running
    ) {}

    private StartupReceiverParser() {}

    public static List<StartupReceiverInfo> parseBootReceivers(String raw, java.util.Set<String> systemPackages) {
        List<StartupReceiverInfo> result = new ArrayList<>();
        if (raw == null || raw.isBlank()) {
            return result;
        }
        int currentPriority = 0;
        for (String line : raw.split("\\r?\\n")) {
            Matcher pm = PRIORITY_PATTERN.matcher(line);
            if (pm.find()) {
                try {
                    currentPriority = Integer.parseInt(pm.group(1));
                } catch (NumberFormatException ignored) {
                    currentPriority = 0;
                }
                continue;
            }
            Matcher cm = COMPONENT_PATTERN.matcher(line);
            if (cm.matches()) {
                String component = cm.group(1).trim();
                int slash = component.indexOf('/');
                if (slash > 0) {
                    String pkg = component.substring(0, slash);
                    boolean isSystem = systemPackages != null && systemPackages.contains(pkg);
                    result.add(new StartupReceiverInfo(pkg, component, currentPriority, isSystem));
                }
                currentPriority = 0;
            }
        }
        result.sort(Comparator.comparing(StartupReceiverInfo::isSystemApp)
                .thenComparing(StartupReceiverInfo::priority, Comparator.reverseOrder())
                .thenComparing(StartupReceiverInfo::packageName));
        return result;
    }

    public static List<AndroidUserInfo> parseUsers(String raw) {
        List<AndroidUserInfo> users = new ArrayList<>();
        if (raw == null || raw.isBlank()) {
            return users;
        }
        for (String line : raw.split("\\r?\\n")) {
            Matcher m = USER_PATTERN.matcher(line);
            if (m.find()) {
                int id = Integer.parseInt(m.group(1));
                String name = m.group(2).trim();
                String flags = m.group(3).trim();
                boolean running = m.group(4) != null;
                users.add(new AndroidUserInfo(id, name, flags, running));
            }
        }
        return users;
    }
}
