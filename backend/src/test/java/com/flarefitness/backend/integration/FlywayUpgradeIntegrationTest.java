package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.assertThat;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Map;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.utility.DockerImageName;

class FlywayUpgradeIntegrationTest {

    private static final DockerImageName MYSQL_IMAGE = DockerImageName
            .parse("mysql:8.4@sha256:c831a0f11348d402b43d77453e17d770be2eef356615a2823fe0f5a0d6c8b9af")
            .asCompatibleSubstituteFor("mysql");

    @Test
    void upgradesAnOldSnapshotWithoutLosingIdentityAndRepairsWorldCupText() throws Exception {
        MySQLContainer<?> mysql = new MySQLContainer<>(MYSQL_IMAGE)
                .withDatabaseName("flare_fitness")
                .withUsername("flare")
                .withPassword("flare-test-password");
        mysql.start();
        try {
            Flyway snapshotFlyway = flyway(mysql, "3");
            snapshotFlyway.migrate();
            seedVersionThreeSnapshot(mysql);

            // Stop just before V11 so a real pre-link redemption row can be
            // preserved by the nullable compatibility column added in V11.
            Flyway versionTenFlyway = flyway(mysql, "10");
            versionTenFlyway.migrate();
            seedVersionTenVoucherRedemption(mysql);
            seedLegacyManagedReviewSyncState(mysql);

            flyway(mysql, "37").migrate();
            try (Connection connection = connection(mysql); var statement = connection.createStatement()) {
                statement.executeUpdate("INSERT INTO sensitive_action_confirmations "
                        + "(id,user_id,session_pseudonym,auth_version,contact_email,contact_verified_at,operation,"
                        + "password_hash,state,created_at,expires_at,version) VALUES "
                        + "('11111111-1111-4111-8111-111111111111','legacy-user','" + "f".repeat(64) + "',0,"
                        + "'fixture@example.test',CURRENT_TIMESTAMP,'PASSWORD_CHANGE','pending-test-hash',"
                        + "'PENDING',CURRENT_TIMESTAMP,DATE_ADD(CURRENT_TIMESTAMP,INTERVAL 5 MINUTE),0)");
            }

            flyway(mysql, "42").migrate();
            seedV43AiRemovalFixture(mysql);

            Flyway latestFlyway = flyway(mysql, null);
            latestFlyway.migrate();

            assertThat(latestFlyway.info().current().getVersion().getVersion()).isEqualTo("54");
            try (Connection connection = connection(mysql)) {
                try (var statement = connection.createStatement()) {
                    statement.executeUpdate("INSERT INTO tbl_khach_hang (id,ten_khach,sdt) VALUES "
                            + "('blank-phone-a','Lab A',''),('blank-phone-b','Lab B',''),"
                            + "('unique-phone-a','Lab C','0930000555')");
                    assertThat(readCount(connection, "SELECT COUNT(*) FROM tbl_khach_hang "
                            + "WHERE id IN ('blank-phone-a','blank-phone-b') AND sdt_active IS NULL")).isEqualTo(2);
                    org.assertj.core.api.Assertions.assertThatExceptionOfType(java.sql.SQLException.class)
                            .isThrownBy(() -> statement.executeUpdate("INSERT INTO tbl_khach_hang (id,ten_khach,sdt) "
                                    + "VALUES ('duplicate-phone-b','Lab D','+84930000555')"));
                }
                assertThat(readString(connection,
                        "SELECT ten_san_pham FROM tbl_san_pham WHERE sku = 'WC-001'"))
                        .isEqualTo("Bộ đồ đội tuyển Đức WorldCup 2026");
                assertThat(readString(connection,
                        "SELECT user_id FROM tbl_khach_hang WHERE id = 'legacy-customer'"))
                        .isEqualTo("legacy-user");
                assertThat(readString(connection,
                        "SELECT id FROM tbl_san_pham WHERE id = 'legacy-worldcup-product'"))
                        .isEqualTo("legacy-worldcup-product");
                assertThat(readString(connection,
                        "SELECT email_verified_at FROM tbl_nguoi_dung WHERE id = 'legacy-user'"))
                        .isNull();
                assertThat(readCount(connection,
                        "SELECT COUNT(*) FROM sensitive_action_confirmations"))
                        .isEqualTo(1);
                assertThat(readString(connection, "SELECT state FROM sensitive_action_confirmations"))
                        .isEqualTo("EXPIRED");
                assertThat(readString(connection, "SELECT password_hash FROM sensitive_action_confirmations")).isNull();
                assertThat(readString(connection, "SELECT policy_id FROM sensitive_action_confirmations"))
                        .isEqualTo("legacy-unbound");
                assertThat(readString(connection,
                        "SELECT password FROM tbl_nguoi_dung WHERE id = 'legacy-plaintext-user'"))
                        .startsWith("{reset-required}")
                        .isNotEqualTo("plain-text-password");
                assertThat(readString(connection,
                        "SELECT reason FROM tbl_tai_khoan_can_dat_lai_mat_khau "
                                + "WHERE user_id = 'legacy-plaintext-user'"))
                        .isEqualTo("LEGACY_NON_BCRYPT_PASSWORD");
                assertThat(readString(connection,
                        "SELECT index_name FROM information_schema.statistics "
                                + "WHERE table_schema = DATABASE() AND table_name = 'tbl_don_hang' "
                                + "AND index_name = 'idx_tbl_don_hang_active_cursor'"))
                        .isEqualTo("idx_tbl_don_hang_active_cursor");
                assertThat(readString(connection,
                        "SELECT constraint_name FROM information_schema.referential_constraints "
                                + "WHERE constraint_schema = DATABASE() "
                                + "AND table_name = 'tbl_su_dung_ma_giam_gia' "
                                + "AND constraint_name = 'fk_voucher_redemption_order'"))
                        .isEqualTo("fk_voucher_redemption_order");
                assertThat(readString(connection,
                        "SELECT order_id FROM tbl_su_dung_ma_giam_gia WHERE id = 'legacy-redemption'"))
                        .isNull();
                assertThat(readCount(connection,
                        "SELECT COUNT(*) FROM tbl_sync_state "
                                + "WHERE scope = 'APP' AND owner_id IS NULL AND state_key = 'managed-reviews'"))
                        .isZero();
                assertThat(readCount(connection,
                        "SELECT COUNT(*) FROM tbl_sync_state WHERE id = 'preserved-managed-reviews'"))
                        .isEqualTo(1);
                assertThat(readCount(connection,
                        "SELECT COUNT(*) FROM information_schema.tables "
                                + "WHERE table_schema = DATABASE() AND table_name LIKE 'siem_%'"))
                        .isGreaterThanOrEqualTo(10);
                assertThat(readString(connection,
                        "SELECT COLUMN_DEFAULT FROM information_schema.columns "
                                + "WHERE table_schema = DATABASE() AND table_name = 'siem_incidents' "
                                + "AND column_name = 'incident_nature'"))
                        .isEqualTo("UNKNOWN");
                assertThat(readString(connection,
                        "SELECT role FROM tbl_nguoi_dung WHERE id='v43-soc-actor'"))
                        .isEqualTo("SOC");
                assertThat(readString(connection,
                        "SELECT auth_version FROM tbl_nguoi_dung WHERE id='v43-soc-actor'"))
                        .isEqualTo("1");
                assertThat(readCount(connection,
                        "SELECT COUNT(*) FROM siem_incidents WHERE id='v43-ai-case'"))
                        .isZero();
                String bridgeId = readString(connection,
                        "SELECT incident_id FROM siem_containment_actions WHERE id='v43-containment'");
                assertThat(readString(connection, "SELECT display_code FROM siem_incidents WHERE id='" + bridgeId + "'"))
                        .matches("INC-[0-9]{6}-[0-9]{5}");
                assertThat(readCount(connection, "SELECT COUNT(*) FROM siem_incidents WHERE display_code IS NULL")).isZero();
                assertThat(bridgeId).startsWith("sc-");
                assertThat(readCount(connection,
                        "SELECT COUNT(*) FROM siem_incidents WHERE id='" + bridgeId
                                + "' AND origin='MANUAL' AND rule_id='SOC_CONTROL_REVIEW'"))
                        .isEqualTo(1);
                assertThat(readCount(connection,
                        "SELECT COUNT(*) FROM siem_ai_archive_receipts WHERE consumed_at IS NOT NULL"))
                        .isEqualTo(1);
                assertThat(readString(connection,
                        "SELECT session_pseudonym FROM siem_security_events WHERE id='v43-auth-event'"))
                        .isEqualTo("session-hash-kept");
            }
            assertThat(latestFlyway.migrate().migrationsExecuted).isZero();
        } finally {
            mysql.stop();
        }
    }

    private Flyway flyway(MySQLContainer<?> mysql, String target) {
        var configuration = Flyway.configure()
                .dataSource(mysql.getJdbcUrl(), mysql.getUsername(), mysql.getPassword())
                .locations("classpath:db/migration");
        if (target != null) {
            configuration.target(target);
        }
        return configuration.load();
    }

    private void seedV43AiRemovalFixture(MySQLContainer<?> mysql) throws Exception {
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC).withNano(0);
        try (Connection connection = connection(mysql)) {
            AwsBackupUpgradeRehearsal.insertSocUser(connection, "v43-soc-actor", "v43_soc_actor");
            AwsBackupUpgradeRehearsal.insertAiIncident(connection, "v43-ai-case", now);
            AwsBackupUpgradeRehearsal.insertAiControlFixture(connection, "v43-ai-case", "v43-containment",
                    "v43-evidence", "v43-alert", "v43-finding", "v43-soc-actor", now);
            AwsBackupUpgradeRehearsal.insertBehaviorWindow(connection, "v43-window", "v43-soc-actor", now);
            AwsBackupUpgradeRehearsal.insertRawEvent(connection, "v43-auth-event", now);
            Map<String, Long> counts = AwsBackupUpgradeRehearsal.archiveCounts(connection);
            AwsBackupUpgradeRehearsal.createArchiveReceipt(connection, "a".repeat(64), "local-v43-fixture",
                    counts, now);
        }
    }

    private void seedVersionThreeSnapshot(MySQLContainer<?> mysql) throws Exception {
        try (Connection connection = connection(mysql)) {
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO tbl_nguoi_dung
                        (id, username, password, role, ho_ten, email, trang_thai, is_deleted)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                statement.setString(1, "legacy-user");
                statement.setString(2, "legacy_customer");
                statement.setString(3, "$2a$12$Z8xXRjkmASDQSZXYwYEwZOqBzW7WSTl4YpJrB2O2A1s2dWmQWdd5S");
                statement.setString(4, "CUSTOMER");
                statement.setString(5, "Legacy Customer");
                statement.setString(6, "legacy@example.test");
                statement.setString(7, "Hoat dong");
                statement.setBoolean(8, false);
                statement.executeUpdate();
            }

            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO tbl_nguoi_dung
                        (id, username, password, role, ho_ten, email, trang_thai, is_deleted)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                statement.setString(1, "legacy-plaintext-user");
                statement.setString(2, "legacy_plaintext_customer");
                statement.setString(3, "plain-text-password");
                statement.setString(4, "CUSTOMER");
                statement.setString(5, "Legacy Plaintext Customer");
                statement.setString(6, "legacy-plaintext@example.test");
                statement.setString(7, "Hoat dong");
                statement.setBoolean(8, false);
                statement.executeUpdate();
            }

            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO tbl_khach_hang
                        (id, user_id, ten_khach, sdt, email, is_deleted)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """)) {
                statement.setString(1, "legacy-customer");
                statement.setString(2, "legacy-user");
                statement.setString(3, "Legacy Customer");
                statement.setString(4, "0900000001");
                statement.setString(5, "legacy@example.test");
                statement.setBoolean(6, false);
                statement.executeUpdate();
            }

            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO tbl_san_pham
                        (id, ten_san_pham, sku, danh_muc, thuong_hieu, gia_nhap, gia_ban,
                         ton_kho, trang_thai, is_deleted)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                statement.setString(1, "legacy-worldcup-product");
                statement.setString(2, "Broken WorldCup title");
                statement.setString(3, "WC-001");
                statement.setString(4, "Bóng đá");
                statement.setString(5, "Flare");
                statement.setBigDecimal(6, java.math.BigDecimal.valueOf(100_000));
                statement.setBigDecimal(7, java.math.BigDecimal.valueOf(200_000));
                statement.setInt(8, 10);
                statement.setString(9, "Đang bán");
                statement.setBoolean(10, false);
                statement.executeUpdate();
            }
        }
    }

    private void seedVersionTenVoucherRedemption(MySQLContainer<?> mysql) throws Exception {
        try (Connection connection = connection(mysql)) {
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO tbl_ma_giam_gia
                        (ma, nhan, ty_le_giam, gia_tri_don_toi_thieu, giam_toi_da, trang_thai)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """)) {
                statement.setString(1, "LEGACY10");
                statement.setString(2, "Legacy voucher");
                statement.setBigDecimal(3, java.math.BigDecimal.valueOf(0.10));
                statement.setBigDecimal(4, java.math.BigDecimal.ZERO);
                statement.setBigDecimal(5, java.math.BigDecimal.valueOf(100_000));
                statement.setString(6, "ACTIVE");
                statement.executeUpdate();
            }
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO tbl_phan_bo_ma_giam_gia
                        (id, user_id, voucher_code, so_luong, so_luong_da_dung, trang_thai, ngay_cap)
                    VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    """)) {
                statement.setString(1, "legacy-voucher-assignment");
                statement.setString(2, "legacy-user");
                statement.setString(3, "LEGACY10");
                statement.setInt(4, 1);
                statement.setInt(5, 1);
                statement.setString(6, "ACTIVE");
                statement.executeUpdate();
            }
            try (PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO tbl_su_dung_ma_giam_gia
                        (id, assignment_id, user_id, voucher_code, subtotal, so_tien_giam, ngay_su_dung)
                    VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    """)) {
                statement.setString(1, "legacy-redemption");
                statement.setString(2, "legacy-voucher-assignment");
                statement.setString(3, "legacy-user");
                statement.setString(4, "LEGACY10");
                statement.setBigDecimal(5, java.math.BigDecimal.valueOf(500_000));
                statement.setBigDecimal(6, java.math.BigDecimal.valueOf(50_000));
                statement.executeUpdate();
            }
        }
    }

    private void seedLegacyManagedReviewSyncState(MySQLContainer<?> mysql) throws Exception {
        try (Connection connection = connection(mysql);
                PreparedStatement statement = connection.prepareStatement("""
                        INSERT INTO tbl_sync_state
                            (id, scope, owner_id, state_key, payload, ngay_cap_nhat)
                        VALUES
                            ('legacy-managed-reviews', 'APP', NULL, 'managed-reviews', '[]', CURRENT_TIMESTAMP),
                            ('preserved-managed-reviews', 'USER', 'legacy-user', 'managed-reviews', '[]', CURRENT_TIMESTAMP)
                        """)) {
            statement.executeUpdate();
        }
    }

    private Connection connection(MySQLContainer<?> mysql) throws Exception {
        return DriverManager.getConnection(mysql.getJdbcUrl(), mysql.getUsername(), mysql.getPassword());
    }

    private String readString(Connection connection, String sql) throws Exception {
        try (PreparedStatement statement = connection.prepareStatement(sql);
                ResultSet result = statement.executeQuery()) {
            assertThat(result.next()).isTrue();
            return result.getString(1);
        }
    }

    private long readCount(Connection connection, String sql) throws Exception {
        try (PreparedStatement statement = connection.prepareStatement(sql);
                ResultSet result = statement.executeQuery()) {
            assertThat(result.next()).isTrue();
            return result.getLong(1);
        }
    }
}
