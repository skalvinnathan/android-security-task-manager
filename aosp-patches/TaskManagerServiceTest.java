// DRAFT — Uncompiled AOSP `atest` unit test suite for TaskManagerService.
// Target path in AOSP:
//   frameworks/base/services/tests/servicestests/src/com/android/server/taskmanager/TaskManagerServiceTest.java
// Run on Linux AOSP checkout:
//   atest TaskManagerServiceTest
package com.android.server.taskmanager;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class TaskManagerServiceTest {

    @Test
    public void testProtectedCoreAndMainlinePackages() {
        assertTrue(TaskManagerService.isProtectedPackage("system_server"));
        assertTrue(TaskManagerService.isProtectedPackage("com.android.systemui"));
        assertTrue(TaskManagerService.isProtectedPackage("com.android.shell"));
        assertTrue(TaskManagerService.isProtectedPackage("com.android.permissioncontroller"));
        assertTrue(TaskManagerService.isProtectedPackage("com.android.networkstack.process"));
        assertTrue(TaskManagerService.isProtectedPackage("com.google.android.networkstack.tethering"));
        assertTrue(TaskManagerService.isProtectedPackage("android.process.acore"));
        assertTrue(TaskManagerService.isProtectedPackage("com.google.process.gservices"));
        assertFalse(TaskManagerService.isProtectedPackage("com.example.userapp"));
    }

    @Test
    public void testRiskScoringProtectedAlwaysZero() {
        int score = TaskManagerService.computeRiskScore(
                true, true,
                TaskManagerService.RISK_HIGH_CPU_BACKGROUND
                        | TaskManagerService.RISK_HIGH_RAM
                        | TaskManagerService.RISK_ACCESSIBILITY_ACTIVE);
        assertEquals(0, score);
    }

    @Test
    public void testRiskScoringDropperComboCritical() {
        int score = TaskManagerService.computeRiskScore(
                false, false,
                TaskManagerService.RISK_UNKNOWN_INSTALLER
                        | TaskManagerService.RISK_CAN_INSTALL_APPS
                        | TaskManagerService.RISK_INSTALLED_OTHER_APPS);
        // 20 (unknown) + 12 (can install) + 20 (installed child) + 20 (dropper combo) = 72
        assertEquals(72, score);
    }

    @Test
    public void testRiskScoringTrojanHookComboCapped() {
        int score = TaskManagerService.computeRiskScore(
                false, false,
                TaskManagerService.RISK_UNKNOWN_INSTALLER
                        | TaskManagerService.RISK_ACCESSIBILITY_ACTIVE
                        | TaskManagerService.RISK_NOTIFICATION_LISTENER_ACTIVE
                        | TaskManagerService.RISK_DEVICE_ADMIN_ACTIVE
                        | TaskManagerService.RISK_OVERLAY_ALLOWED);
        assertEquals(100, score);
    }

    @Test
    public void testRiskScoringSystemAppStaysLow() {
        int score = TaskManagerService.computeRiskScore(
                false, true,
                TaskManagerService.RISK_NOTIFICATION_LISTENER_ACTIVE);
        assertEquals(5, score);
    }
}
