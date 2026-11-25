package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.*;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.utility.DockerImageName;

import java.sql.*;

/**
 * Rehearsal on an isolated schema-44 database and a real SQL backup, never an existing environment.
 */
class SocDesktopV2MigrationTest {
    @Test
    void restoresSchema44BackupThenAppliesOnlyAdditiveV2Migrations() throws Exception {
        try (var db =
                new MySQLContainer<>(
                                DockerImageName.parse(
                                                "mysql:8.4@sha256:c831a0f11348d402b43d77453e17d770be2eef356615a2823fe0f5a0d6c8b9af")
                                        .asCompatibleSubstituteFor("mysql"))
                        .withDatabaseName("source44")
                        .withUsername("fixture")
                        .withPassword("isolated-restore-fixture")) {
            db.start();
            Flyway.configure()
                    .dataSource(db.getJdbcUrl(), db.getUsername(), db.getPassword())
                    .target("44")
                    .load()
                    .migrate();
            try (var c =
                            DriverManager.getConnection(
                                    db.getJdbcUrl(), db.getUsername(), db.getPassword());
                    var s = c.createStatement()) {
                s.executeUpdate(
                        "INSERT INTO tbl_nguoi_dung(id,username,password,role,ho_ten,auth_version)"
                            + " VALUES"
                            + " ('preserved-user','migration_fixture','{reset-required}fixture','SOC','Migration"
                            + " fixture',9)");
                s.executeUpdate(
                        "INSERT INTO"
                            + " siem_ingestion_checkpoint(id,stream_name,last_event_timestamp,updated_at)"
                            + " VALUES ('fixture-checkpoint','fixture-stream','2026-11-10"
                            + " 12:00:00','2026-11-10 12:01:00') ON DUPLICATE KEY UPDATE"
                            + " last_event_timestamp='2026-11-10 12:00:00'");
            }
            var dump =
                    db.execInContainer(
                            "sh",
                            "-c",
                            "MYSQL_PWD=isolated-restore-fixture mysqldump -uroot"
                                + " --single-transaction --routines --triggers --no-tablespaces"
                                + " --set-gtid-purged=OFF source44 > /tmp/source44.sql");
            assertThat(dump.getExitCode()).isZero();
            var restore =
                    db.execInContainer(
                            "sh",
                            "-c",
                            "MYSQL_PWD=isolated-restore-fixture mysql -uroot -e 'CREATE DATABASE"
                                + " restored44' && MYSQL_PWD=isolated-restore-fixture mysql -uroot"
                                + " restored44 < /tmp/source44.sql");
            assertThat(restore.getExitCode()).as(restore.getStderr()).isZero();
            String url = db.getJdbcUrl().replace("/source44", "/restored44");
            var upgrade = Flyway.configure().dataSource(url, "root", db.getPassword()).load();
            assertThat(upgrade.info().current().getVersion().toString()).isEqualTo("44");
            assertThat(upgrade.migrate().migrationsExecuted).isEqualTo(10);
            assertThat(upgrade.info().current().getVersion().toString()).isEqualTo("54");
            upgrade.validate();
            assertThat(upgrade.migrate().migrationsExecuted).isZero();
            try (var c = DriverManager.getConnection(url, "root", db.getPassword());
                    var s = c.createStatement()) {
                try (var r =
                        s.executeQuery(
                                "SELECT role,auth_version FROM tbl_nguoi_dung WHERE"
                                    + " id='preserved-user'")) {
                    assertThat(r.next()).isTrue();
                    assertThat(r.getString(1)).isEqualTo("SOC");
                    assertThat(r.getLong(2)).isEqualTo(9);
                }
                try (var r =
                        s.executeQuery(
                                "SELECT scan_until,last_event_timestamp FROM"
                                    + " siem_ingestion_checkpoint WHERE id='fixture-checkpoint'")) {
                    assertThat(r.next()).isTrue();
                    assertThat(r.getObject(1)).isNull();
                    assertThat(r.getString(2)).startsWith("2026-11-10 12:00:00");
                }
                try (var r = s.executeQuery("SELECT COUNT(*) FROM auth_sessions")) {
                    r.next();
                    assertThat(r.getLong(1)).isZero();
                }
            }
            // Restoring the backup remains schema 44; no in-place downgrade/repair is attempted.
            assertThat(
                            Flyway.configure()
                                    .dataSource(db.getJdbcUrl(), db.getUsername(), db.getPassword())
                                    .target("44")
                                    .load()
                                    .info()
                                    .current()
                                    .getVersion()
                                    .toString())
                    .isEqualTo("44");
        }
    }
}
