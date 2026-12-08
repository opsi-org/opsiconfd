# opsiconfd is part of the device management solution opsi http://www.opsi.org
# Copyright (c) 2008-2026 uib GmbH <info@uib.de>
# All rights reserved.
# License: AGPL-3.0-only

"""
test update database
"""

from __future__ import annotations

from unittest.mock import patch
from uuid import uuid4

import pytest

from opsiconfd.backend.mysql import MySQLConnection
from opsiconfd.backend.mysql.schema import CREATE_TABLES_SQL as CURRENT_CREATE_TABLES_SQL
from opsiconfd.backend.mysql.schema import create_audit_hardware_tables, get_create_tables_sql, update_database

CREATE_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS `CONFIG` (
	`configId` varchar(200) NOT NULL,
	`type` varchar(30) NOT NULL,
	`description` varchar(256) DEFAULT NULL,
	`multiValue` tinyint(1) NOT NULL DEFAULT '0',
	`editable` tinyint(1) NOT NULL DEFAULT '1',
	PRIMARY KEY (`configId`),
	KEY `index_config_type` (`type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `CONFIG_STATE` (
	`configId` varchar(200) NOT NULL,
	`objectId` varchar(255) NOT NULL,
	`values` text,
	PRIMARY KEY (`configId`,`objectId`),
	KEY `index_config_state_configId` (`configId`),
	KEY `index_config_state_objectId` (`objectId`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `CONFIG_VALUE` (
	`config_value_id` int(11) NOT NULL AUTO_INCREMENT,
	`configId` varchar(200) NOT NULL,
	`value` text,
	`isDefault` tinyint(1) DEFAULT NULL,
	PRIMARY KEY (`config_value_id`),
	KEY `configId` (`configId`),
	FOREIGN KEY (`configId`)
		REFERENCES `CONFIG` (`configId`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `GROUP` (
	`type` varchar(30) NOT NULL,
	`groupId` varchar(255) NOT NULL,
	`parentGroupId` varchar(255) DEFAULT NULL,
	`description` varchar(100) DEFAULT NULL,
	`notes` varchar(500) DEFAULT NULL,
	PRIMARY KEY (`type`,`groupId`),
	KEY `index_group_parentGroupId` (`parentGroupId`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `HOST` (
	`hostId` varchar(255) NOT NULL,
	`type` varchar(30) DEFAULT NULL,
	`description` varchar(100) DEFAULT NULL,
	`notes` varchar(500) DEFAULT NULL,
	`hardwareAddress` varchar(17) DEFAULT NULL,
	`ipAddress` varchar(255) DEFAULT NULL,
	`inventoryNumber` varchar(64) DEFAULT NULL,
	`created` timestamp NULL DEFAULT NULL,
	`lastSeen` timestamp NULL DEFAULT NULL,
	`opsiHostKey` varchar(32) DEFAULT NULL,
	`oneTimePassword` varchar(32) DEFAULT NULL,
	`systemUUID` varchar(36) DEFAULT NULL,
	`maxBandwidth` int(11) DEFAULT NULL,
	`depotLocalUrl` varchar(128) DEFAULT NULL,
	`depotRemoteUrl` varchar(255) DEFAULT NULL,
	`depotWebdavUrl` varchar(255) DEFAULT NULL,
	`repositoryLocalUrl` varchar(128) DEFAULT NULL,
	`repositoryRemoteUrl` varchar(255) DEFAULT NULL,
	`networkAddress` varchar(31) DEFAULT NULL,
	`isMasterDepot` tinyint(1) DEFAULT NULL,
	`masterDepotId` varchar(255) DEFAULT NULL,
	`workbenchLocalUrl` varchar(128) DEFAULT NULL,
	`workbenchRemoteUrl` varchar(255) DEFAULT NULL,
	PRIMARY KEY (`hostId`),
	UNIQUE KEY `systemUUID` (`systemUUID`),
	KEY `index_host_type` (`type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `LICENSE_CONTRACT` (
	`licenseContractId` varchar(100) NOT NULL,
	`type` varchar(30) NOT NULL,
	`description` varchar(100) DEFAULT NULL,
	`notes` varchar(1000) DEFAULT NULL,
	`partner` varchar(100) DEFAULT NULL,
	`conclusionDate` timestamp NULL DEFAULT NULL,
	`notificationDate` timestamp NULL DEFAULT NULL,
	`expirationDate` timestamp NULL DEFAULT NULL,
	PRIMARY KEY (`licenseContractId`),
	KEY `index_license_contract_type` (`type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `LICENSE_POOL` (
	`licensePoolId` varchar(100) NOT NULL,
	`type` varchar(30) NOT NULL,
	`description` varchar(200) DEFAULT NULL,
	PRIMARY KEY (`licensePoolId`),
	KEY `index_license_pool_type` (`type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `OBJECT_TO_GROUP` (
	`groupType` varchar(30) NOT NULL,
	`groupId` varchar(255) NOT NULL,
	`objectId` varchar(255) NOT NULL,
	PRIMARY KEY (`groupType`,`groupId`,`objectId`),
	KEY `groupType` (`groupType`,`groupId`),
	KEY `index_object_to_group_objectId` (`objectId`),
	FOREIGN KEY (`groupType`, `groupId`)
		REFERENCES `GROUP` (`type`, `groupId`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `OPSI_SCHEMA` (
	`version` int(11) NOT NULL,
	`updateStarted` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
	`updateEnded` timestamp NULL DEFAULT NULL,
	PRIMARY KEY (`version`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `PRODUCT` (
	`productId` varchar(255) NOT NULL,
	`productVersion` varchar(32) NOT NULL,
	`packageVersion` varchar(16) NOT NULL,
	`type` varchar(32) NOT NULL,
	`name` varchar(128) NOT NULL DEFAULT '',
	`licenseRequired` tinyint(1) NOT NULL DEFAULT '0',
	`setupScript` varchar(50) DEFAULT NULL,
	`uninstallScript` varchar(50) DEFAULT NULL,
	`updateScript` varchar(50) DEFAULT NULL,
	`alwaysScript` varchar(50) DEFAULT NULL,
	`onceScript` varchar(50) DEFAULT NULL,
	`customScript` varchar(50) DEFAULT NULL,
	`userLoginScript` varchar(50) DEFAULT NULL,
	`priority` int(11) DEFAULT '0',
	`description` text,
	`advice` text,
	`pxeConfigTemplate` varchar(50) DEFAULT NULL,
	`changelog` text,
	PRIMARY KEY (`productId`,`productVersion`,`packageVersion`),
	KEY `index_product_type` (`type`),
	KEY `index_productId` (`productId`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `PRODUCT_DEPENDENCY` (
	`productId` varchar(255) NOT NULL,
	`productVersion` varchar(32) NOT NULL,
	`packageVersion` varchar(16) NOT NULL,
	`productAction` varchar(16) NOT NULL,
	`requiredProductId` varchar(255) NOT NULL,
	`requiredProductVersion` varchar(32) DEFAULT NULL,
	`requiredPackageVersion` varchar(16) DEFAULT NULL,
	`requiredAction` varchar(16) DEFAULT NULL,
	`requiredInstallationStatus` varchar(16) DEFAULT NULL,
	`requirementType` varchar(16) DEFAULT NULL,
	PRIMARY KEY (`productId`,`productVersion`,`packageVersion`,`productAction`,`requiredProductId`),
	FOREIGN KEY (`productId`, `productVersion`, `packageVersion`)
		REFERENCES `PRODUCT` (`productId`, `productVersion`, `packageVersion`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `PRODUCT_ID_TO_LICENSE_POOL` (
	`licensePoolId` varchar(100) NOT NULL,
	`productId` varchar(255) NOT NULL,
	PRIMARY KEY (`licensePoolId`,`productId`),
	FOREIGN KEY (`licensePoolId`)
		REFERENCES `LICENSE_POOL` (`licensePoolId`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `PRODUCT_ON_CLIENT` (
	`productId` varchar(255) NOT NULL,
	`clientId` varchar(255) NOT NULL,
	`productType` varchar(16) NOT NULL,
	`targetConfiguration` varchar(16) DEFAULT NULL,
	`installationStatus` varchar(16) NOT NULL DEFAULT 'not_installed',
	`actionRequest` varchar(16) NOT NULL DEFAULT 'none',
	`actionProgress` varchar(255) DEFAULT NULL,
	`actionResult` varchar(16) DEFAULT NULL,
	`lastAction` varchar(16) DEFAULT NULL,
	`productVersion` varchar(32) DEFAULT NULL,
	`packageVersion` varchar(16) DEFAULT NULL,
	`modificationTime` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
	PRIMARY KEY (`productId`,`productType`,`clientId`),
	UNIQUE KEY `productId-clientId` (`productId`,`clientId`),
	KEY `FK_PRODUCT_ON_CLIENT_HOST` (`clientId`),
	FOREIGN KEY (`clientId`)
		REFERENCES `HOST` (`hostId`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `PRODUCT_ON_DEPOT` (
	`productId` varchar(255) NOT NULL,
	`productVersion` varchar(32) NOT NULL,
	`packageVersion` varchar(16) NOT NULL,
	`depotId` varchar(255) NOT NULL,
	`productType` varchar(16) NOT NULL,
	`locked` tinyint(1) NOT NULL DEFAULT '0',
	PRIMARY KEY (`productId`,`productType`,`productVersion`,`packageVersion`,`depotId`),
	UNIQUE KEY `productId-depotId` (`productId`,`depotId`),
	KEY `productId-productVersion-packageVersion` (`productId`,`productVersion`,`packageVersion`),
	KEY `depotId` (`depotId`),
	KEY `index_product_on_depot_productType` (`productType`),
	FOREIGN KEY (`productId`)
		REFERENCES `PRODUCT` (`productId`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `PRODUCT_PROPERTY` (
	`productId` varchar(255) NOT NULL,
	`productVersion` varchar(32) NOT NULL,
	`packageVersion` varchar(16) NOT NULL,
	`propertyId` varchar(200) NOT NULL,
	`type` varchar(30) NOT NULL,
	`description` text,
	`multiValue` tinyint(1) NOT NULL DEFAULT '0',
	`editable` tinyint(1) NOT NULL DEFAULT '1',
	PRIMARY KEY (`productId`,`productVersion`,`packageVersion`,`propertyId`),
	KEY `index_product_property_type` (`type`),
	FOREIGN KEY (`productId`, `productVersion`, `packageVersion`)
		REFERENCES `PRODUCT` (`productId`, `productVersion`, `packageVersion`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `PRODUCT_PROPERTY_STATE` (
	`productId` varchar(255) NOT NULL,
	`propertyId` varchar(200) NOT NULL,
	`objectId` varchar(255) NOT NULL,
	`values` text,
	PRIMARY KEY (`productId`,`propertyId`,`objectId`),
	KEY `index_product_property_state_objectId` (`objectId`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `PRODUCT_PROPERTY_VALUE` (
	`product_property_id` int(11) NOT NULL AUTO_INCREMENT,
	`productId` varchar(255) NOT NULL,
	`productVersion` varchar(32) NOT NULL,
	`packageVersion` varchar(16) NOT NULL,
	`propertyId` varchar(200) NOT NULL,
	`value` text,
	`isDefault` tinyint(1) DEFAULT NULL,
	PRIMARY KEY (`product_property_id`),
	KEY `index_product_property_value` (`productId`,`productVersion`,`packageVersion`,`propertyId`),
	FOREIGN KEY (`productId`, `productVersion`, `packageVersion`, `propertyId`)
		REFERENCES `PRODUCT_PROPERTY` (`productId`, `productVersion`, `packageVersion`, `propertyId`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `SOFTWARE` (
	`name` varchar(100) NOT NULL,
	`version` varchar(100) NOT NULL,
	`subVersion` varchar(100) NOT NULL,
	`language` varchar(10) NOT NULL,
	`architecture` varchar(3) NOT NULL,
	`windowsSoftwareId` varchar(100) DEFAULT NULL,
	`windowsDisplayName` varchar(100) DEFAULT NULL,
	`windowsDisplayVersion` varchar(100) DEFAULT NULL,
	`type` varchar(30) NOT NULL,
	`installSize` bigint(20) DEFAULT NULL,
	PRIMARY KEY (`name`,`version`,`subVersion`,`language`,`architecture`),
	KEY `index_software_windowsSoftwareId` (`windowsSoftwareId`),
	KEY `index_software_type` (`type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `SOFTWARE_CONFIG` (
	`clientId` varchar(255) NOT NULL,
	`name` varchar(100) NOT NULL,
	`version` varchar(100) NOT NULL,
	`subVersion` varchar(100) NOT NULL,
	`language` varchar(10) NOT NULL,
	`architecture` varchar(3) NOT NULL,
	`uninstallString` varchar(200) DEFAULT NULL,
	`binaryName` varchar(100) DEFAULT NULL,
	`firstseen` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
	`lastseen` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
	`state` tinyint(4) NOT NULL,
	`usageFrequency` int(11) NOT NULL DEFAULT '-1',
	`lastUsed` timestamp NULL DEFAULT NULL,
	`licenseKey` varchar(1024) DEFAULT NULL,
	PRIMARY KEY (`clientId`,`name`,`version`,`subVersion`,`language`,`architecture`),
	KEY `index_software_config_clientId` (`clientId`),
	KEY `index_software_config_nvsla` (`name`,`version`,`subVersion`,`language`,`architecture`),
	FOREIGN KEY (`clientId`)
		REFERENCES `HOST` (`hostId`)
		ON DELETE CASCADE ON UPDATE CASCADE,
	FOREIGN KEY (`name`, `version`, `subVersion`, `language`, `architecture`)
		REFERENCES `SOFTWARE` (`name`, `version`, `subVersion`, `language`, `architecture`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `SOFTWARE_LICENSE` (
	`softwareLicenseId` varchar(100) NOT NULL,
	`licenseContractId` varchar(100) NOT NULL,
	`type` varchar(30) NOT NULL,
	`boundToHost` varchar(255) DEFAULT NULL,
	`maxInstallations` int(11) NOT NULL DEFAULT '1',
	`expirationDate` timestamp NULL DEFAULT NULL,
	PRIMARY KEY (`softwareLicenseId`),
	KEY `licenseContractId` (`licenseContractId`),
	KEY `index_software_license_type` (`type`),
	KEY `index_software_license_boundToHost` (`boundToHost`),
	FOREIGN KEY (`licenseContractId`)
		REFERENCES `LICENSE_CONTRACT` (`licenseContractId`),
	FOREIGN KEY (`boundToHost`)
		REFERENCES `HOST` (`hostId`)
		ON DELETE SET NULL ON UPDATE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `SOFTWARE_LICENSE_TO_LICENSE_POOL` (
	`softwareLicenseId` varchar(100) NOT NULL,
	`licensePoolId` varchar(100) NOT NULL,
	`licenseKey` varchar(1024) DEFAULT NULL,
	PRIMARY KEY (`softwareLicenseId`,`licensePoolId`),
	KEY `licensePoolId` (`licensePoolId`),
	FOREIGN KEY (`softwareLicenseId`)
		REFERENCES `SOFTWARE_LICENSE` (`softwareLicenseId`),
	FOREIGN KEY (`licensePoolId`)
		REFERENCES `LICENSE_POOL` (`licensePoolId`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `USER` (
	`userId` varchar(200) NOT NULL,
	`created` timestamp NULL DEFAULT NULL,
	`lastLogin` timestamp NULL DEFAULT NULL,
	`mfaState` varchar(16) DEFAULT NULL,
	`otpSecret` varchar(32) DEFAULT NULL,
	PRIMARY KEY (`userId`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `WINDOWS_SOFTWARE_ID_TO_PRODUCT` (
	`windowsSoftwareId` varchar(100) NOT NULL,
	`productId` varchar(255) NOT NULL,
	PRIMARY KEY (`windowsSoftwareId`,`productId`),
	KEY `index_productId` (`productId`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `LICENSE_ON_CLIENT` (
	`softwareLicenseId` varchar(100) NOT NULL,
	`licensePoolId` varchar(100) NOT NULL,
	`clientId` varchar(255) NOT NULL,
	`licenseKey` varchar(1024) DEFAULT NULL,
	`notes` varchar(1024) DEFAULT NULL,
	PRIMARY KEY (`softwareLicenseId`,`licensePoolId`,`clientId`),
	KEY `softwareLicenseId` (`softwareLicenseId`,`licensePoolId`),
	KEY `index_license_on_client_clientId` (`clientId`),
	FOREIGN KEY (`softwareLicenseId`, `licensePoolId`)
		REFERENCES `SOFTWARE_LICENSE_TO_LICENSE_POOL` (`softwareLicenseId`, `licensePoolId`),
	FOREIGN KEY (`clientId`)
		REFERENCES `HOST` (`hostId`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

CREATE TABLE IF NOT EXISTS `AUDIT_SOFTWARE_TO_LICENSE_POOL` (
	`licensePoolId` varchar(100) NOT NULL,
	`name` varchar(100) NOT NULL,
	`version` varchar(100) NOT NULL,
	`subVersion` varchar(100) NOT NULL,
	`language` varchar(10) NOT NULL,
	`architecture` varchar(3) NOT NULL,
	PRIMARY KEY (`licensePoolId`,`name`,`version`,`subVersion`,`language`,`architecture`),
	KEY `licensePoolId` (`licensePoolId`),
	FOREIGN KEY (`licensePoolId`)
		REFERENCES `LICENSE_POOL` (`licensePoolId`)
		ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
"""

GET_CONSTRAINTS = """
	SELECT DISTINCT `t1`.`TABLE_NAME`, `t1`.`CONSTRAINT_NAME`, t2.UPDATE_RULE, t2.DELETE_RULE
	FROM `INFORMATION_SCHEMA`.`KEY_COLUMN_USAGE` AS `t1`
	INNER JOIN `INFORMATION_SCHEMA`.`REFERENTIAL_CONSTRAINTS` AS `t2`
	ON `t1`.`CONSTRAINT_SCHEMA` = `t2`.`CONSTRAINT_SCHEMA`
	AND `t1`.`TABLE_NAME` = `t2`.`TABLE_NAME`
	AND `t1`.`CONSTRAINT_NAME` = `t2`.`CONSTRAINT_NAME`
	WHERE `t1`.`TABLE_SCHEMA` LIKE :database
"""


def test_update_database() -> None:
	database = "opsiupgradetest"
	mysql = MySQLConnection()
	mysql.database = database

	with mysql.connection():
		with mysql.session() as session:
			session.execute(f"DROP DATABASE IF EXISTS `{database}`")
			session.execute(f"CREATE DATABASE IF NOT EXISTS `{database}`")
			session.execute(f"USE `{database}`")
			session.execute(CREATE_TABLES_SQL)
			assert session.execute("SELECT DATABASE()").fetchone()[0] == database

		try:
			with mysql.session() as session:
				assert session.execute("SELECT DATABASE()").fetchone()[0] == database
				res = session.execute(GET_CONSTRAINTS, params={"database": database}).fetchall()
				assert len(res) == 17

			update_database(mysql)

			with mysql.session() as session:
				assert session.execute("SELECT DATABASE()").fetchone()[0] == database
				res = session.execute(GET_CONSTRAINTS, params={"database": database}).fetchall()
				assert len(res) == 87
				indexes = session.execute(
					"SHOW INDEX FROM `PRODUCT_ON_CLIENT` WHERE `Key_name` = 'index_product_on_client_actionRequest'"
				).fetchall()
				assert len(indexes) == 1
				assert indexes[0][4] == "actionRequest"
		finally:
			with mysql.session() as session:
				session.execute(f"DROP DATABASE IF EXISTS `{database}`")


def test_update_database_user_description_upgrade() -> None:
	# USER created by versions before schema version 27 has no column description
	database = "opsiupgradetest"
	mysql = MySQLConnection()
	mysql.database = database

	with mysql.connection():
		with mysql.session() as session:
			session.execute(f"DROP DATABASE IF EXISTS `{database}`")
			session.execute(f"CREATE DATABASE IF NOT EXISTS `{database}`")
			session.execute(f"USE `{database}`")
			session.execute(CREATE_TABLES_SQL)
			session.execute("INSERT INTO `USER` (`userId`) VALUES ('existing.user')")
			assert not session.execute("SHOW COLUMNS FROM `USER` LIKE 'description'").fetchone()

		try:
			update_database(mysql)

			with mysql.session() as session:
				column = session.execute("SHOW COLUMNS FROM `USER` LIKE 'description'").fetchone()
				assert column
				assert column[1] == "varchar(255)"
				assert column[2] == "YES"
				row = session.execute("SELECT `description` FROM `USER` WHERE `userId` = 'existing.user'").fetchone()
				assert row[0] is None

			# A second run must not fail on the existing column
			update_database(mysql)
		finally:
			with mysql.session() as session:
				session.execute(f"DROP DATABASE IF EXISTS `{database}`")


def test_update_database_user_description_fresh() -> None:
	database = "opsiupgradetest"
	mysql = MySQLConnection()
	mysql.database = database

	with mysql.connection():
		with mysql.session() as session:
			session.execute(f"DROP DATABASE IF EXISTS `{database}`")
			session.execute(f"CREATE DATABASE IF NOT EXISTS `{database}`")
			session.execute(f"USE `{database}`")

		try:
			update_database(mysql)

			with mysql.session() as session:
				column = session.execute("SHOW COLUMNS FROM `USER` LIKE 'description'").fetchone()
				assert column
				assert column[1] == "varchar(255)"
				assert column[2] == "YES"
		finally:
			with mysql.session() as session:
				session.execute(f"DROP DATABASE IF EXISTS `{database}`")


def test_update_database_audit_log_without_host_id() -> None:
	# AUDIT_LOG created by versions before 4.3.56.10 has no column hostId
	database = "opsiupgradetest"
	mysql = MySQLConnection()
	mysql.database = database

	with mysql.connection():
		with mysql.session() as session:
			session.execute(f"DROP DATABASE IF EXISTS `{database}`")
			session.execute(f"CREATE DATABASE IF NOT EXISTS `{database}`")
			session.execute(f"USE `{database}`")
			session.execute(CREATE_TABLES_SQL)
			session.execute(
				"""
				CREATE TABLE `AUDIT_LOG` (
					`auditLogId` bigint unsigned NOT NULL AUTO_INCREMENT,
					`created` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
					`eventType` varchar(64) NOT NULL,
					`username` varchar(200) DEFAULT NULL,
					`actorType` varchar(32) DEFAULT NULL,
					`actorId` varchar(255) DEFAULT NULL,
					`clientAddress` varchar(45) DEFAULT NULL,
					`userAgent` varchar(512) DEFAULT NULL,
					`message` varchar(1024) DEFAULT NULL,
					PRIMARY KEY (`auditLogId`),
					KEY `index_audit_log_created_eventType` (`created`, `eventType`)
				) ENGINE=InnoDB DEFAULT CHARSET=utf8
				"""
			)

		try:
			update_database(mysql)

			with mysql.session() as session:
				assert session.execute("SHOW COLUMNS FROM `AUDIT_LOG` LIKE 'hostId'").fetchone()
				indexes = {row[2] for row in session.execute("SHOW INDEX FROM `AUDIT_LOG`").fetchall()}
				assert indexes == {
					"PRIMARY",
					"index_audit_log_created",
					"index_audit_log_eventType",
					"index_audit_log_actorType",
					"index_audit_log_hostId",
					"index_audit_log_username",
				}
		finally:
			with mysql.session() as session:
				session.execute(f"DROP DATABASE IF EXISTS `{database}`")


def check_product_on_client_cache_columns(mysql: MySQLConnection) -> None:
	with mysql.session() as session:
		columns = {row[0]: (row[1], row[2], row[4]) for row in session.execute("SHOW COLUMNS FROM `PRODUCT_ON_CLIENT`").fetchall()}
		for column, size in (("cacheRequest", 16), ("cacheStatus", 16), ("cacheVersion", 64), ("cacheInfo", 255)):
			# Type, nullable, default
			assert columns[column] == (f"varchar({size})", "YES", None)
		indexes = session.execute(
			"SHOW INDEX FROM `PRODUCT_ON_CLIENT` WHERE `Key_name` = 'index_product_on_client_cacheRequest'"
		).fetchall()
		assert [index[4] for index in indexes] == ["cacheRequest"]


def test_update_database_product_on_client_cache_attributes_upgrade() -> None:
	# PRODUCT_ON_CLIENT created by versions before schema version 29 has no cache columns
	database = "opsiupgradetest"
	mysql = MySQLConnection()
	mysql.database = database

	with mysql.connection():
		with mysql.session() as session:
			session.execute(f"DROP DATABASE IF EXISTS `{database}`")
			session.execute(f"CREATE DATABASE IF NOT EXISTS `{database}`")
			session.execute(f"USE `{database}`")
			session.execute(CREATE_TABLES_SQL)
			assert not session.execute("SHOW COLUMNS FROM `PRODUCT_ON_CLIENT` LIKE 'cacheRequest'").fetchone()

		try:
			update_database(mysql)
			check_product_on_client_cache_columns(mysql)

			# A second run must not fail on the existing columns and index
			update_database(mysql, force=True)
			check_product_on_client_cache_columns(mysql)
		finally:
			with mysql.session() as session:
				session.execute(f"DROP DATABASE IF EXISTS `{database}`")


def test_update_database_product_on_client_cache_attributes_fresh() -> None:
	database = "opsiupgradetest"
	mysql = MySQLConnection()
	mysql.database = database

	with mysql.connection():
		with mysql.session() as session:
			session.execute(f"DROP DATABASE IF EXISTS `{database}`")
			session.execute(f"CREATE DATABASE IF NOT EXISTS `{database}`")
			session.execute(f"USE `{database}`")

		try:
			update_database(mysql)
			check_product_on_client_cache_columns(mysql)
		finally:
			with mysql.session() as session:
				session.execute(f"DROP DATABASE IF EXISTS `{database}`")


@pytest.mark.parametrize(
	"existing_collation, server_default_collation, expected_collation",
	[
		("utf8mb3_general_ci", "utf8mb3_uca1400_ai_ci", "utf8mb3_general_ci"),
		("utf8mb3_uca1400_ai_ci", "utf8mb3_general_ci", "utf8mb3_uca1400_ai_ci"),
		(None, "utf8mb3_uca1400_ai_ci", "utf8mb3_general_ci"),
	],
	ids=["existing-general-ci", "existing-uca1400", "fresh"],
)
def test_create_tables_use_collation_of_existing_tables_when_server_default_differs(
	existing_collation: str | None, server_default_collation: str, expected_collation: str
) -> None:
	# New tables with foreign keys must match the collation of the existing tables, whatever the server default is
	mysql = MySQLConnection()
	mysql.database = f"opsicollationtest{uuid4().hex}"

	with mysql.connection():
		try:
			with mysql.session() as session:
				if not session.execute(
					"SELECT 1 FROM `INFORMATION_SCHEMA`.`COLLATIONS` WHERE `COLLATION_NAME` = 'uca1400_ai_ci'"
				).fetchone():
					pytest.skip("Requires MariaDB with UCA 14.0.0 collations")

				try:
					if existing_collation:
						# Schema created by an older version, without PRODUCT_ICON
						session.execute(f"SET SESSION character_set_collations = 'utf8mb3={existing_collation}'")
						session.execute(CURRENT_CREATE_TABLES_SQL)
						session.execute("DROP TABLE `PRODUCT_ICON`")

					session.execute(f"SET SESSION character_set_collations = 'utf8mb3={server_default_collation}'")
					session.execute(get_create_tables_sql(session))
					with patch(
						"opsiconfd.backend.rpc.obj_audit_hardware.get_audit_hardware_database_config",
						return_value={"TEST": {"name": {"Scope": "g", "Type": "varchar(255)"}}},
					):
						create_audit_hardware_tables(session, {})
				finally:
					session.execute("SET SESSION character_set_collations = ''")

				collations = session.execute(
					"""
					SELECT DISTINCT `COLLATION_NAME` FROM `INFORMATION_SCHEMA`.`COLUMNS`
					WHERE `TABLE_SCHEMA` = :database AND (`TABLE_NAME`, `COLUMN_NAME`) IN (
						('HOST', 'hostId'), ('PRODUCT', 'productId'), ('PRODUCT_ICON', 'productId'),
						('HARDWARE_CONFIG_TEST', 'hostId')
					)
					""",
					params={"database": mysql.database},
				).fetchall()
				assert {row[0] for row in collations} == {expected_collation}

				session.execute(
					"INSERT INTO `PRODUCT` (`productId`, `productVersion`, `packageVersion`, `type`) "
					"VALUES ('test-product', '1.0', '1', 'LocalbootProduct')"
				)
				session.execute(
					"INSERT INTO `PRODUCT_ICON` "
					"(`productId`, `productVersion`, `packageVersion`, `variant`, `mediaType`, `size`, `hash`, `data`) "
					"VALUES ('test-product', '1.0', '1', 'default', 'image/png', 1, 'test-hash', X'00')"
				)
				session.execute("DELETE FROM `PRODUCT` WHERE `productId` = 'test-product'")
				assert session.execute("SELECT COUNT(*) FROM `PRODUCT_ICON`").scalar() == 0
		finally:
			with mysql.session() as session:
				session.execute(f"DROP DATABASE IF EXISTS `{mysql.database}`")
