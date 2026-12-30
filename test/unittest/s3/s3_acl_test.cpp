#include "catch.hpp"

#include "s3/mock_s3_server.hpp"
#include "s3/s3_test_helper.hpp"

#include "duckdb.hpp"
#include "duckdb/common/file_system.hpp"
#include "duckdb/common/multi_file/multi_file_list.hpp"
#include "duckdb/common/string_util.hpp"

namespace duckdb {

namespace {

static constexpr const char *ACL = "bucket-owner-full-control";
static constexpr const char *SIGNED = "KEY_ID 'key', SECRET 'secret',";
static constexpr const char *UNSIGNED = "";
static constexpr const char *ACL_OPTION = "ACL 'bucket-owner-full-control'";
static constexpr const char *ACL_EXTRA_HEADER =
    "EXTRA_HTTP_HEADERS MAP {'X-Amz-Acl': 'bucket-owner-full-control', 'X-Other': 'other'}";

static void WriteObject(Connection &con, idx_t size, bool abort = false) {
	auto &fs = FileSystem::GetFileSystem(*con.context);
	auto handle =
	    fs.OpenFile(S3TestHelper::S3_PATH, FileFlags::FILE_FLAGS_WRITE | FileFlags::FILE_FLAGS_FILE_CREATE_NEW);
	string payload(size, 'x');
	handle->Write(*con.context, &payload[0], payload.size());
	if (abort) {
		handle->AbortWrite();
	} else {
		handle->Close();
	}
}

static void RunACLMatrix(const string &client_implementation, const string &secret_type, const string &credentials,
                         const string &acl_config) {
	static constexpr idx_t MULTIPART_SIZE = 10ULL * 1024ULL * 1024ULL + 1;
	MockS3ServerConfig config;
	config.auth.stale_key_id = "NEVER_STALE";
	MockS3Server server(std::move(config));

	DuckDB db(nullptr);
	Connection con(db);
	S3TestHelper::LoadExtension(db);
	S3TestHelper::RequireQueryOk(con,
	                             StringUtil::Format("SET httpfs_client_implementation='%s'", client_implementation));
	S3TestHelper::RequireQueryOk(con, "SET enable_global_s3_configuration=false");
	S3TestHelper::RequireQueryOk(con, "SET s3_uploader_max_filesize='50GB'");
	S3TestHelper::RequireQueryOk(con, StringUtil::Format(R"(
CREATE SECRET acl_secret (
	TYPE %s, SCOPE 's3://refresh-bucket/', %s REGION 'us-east-1', ENDPOINT '%s', USE_SSL false, URL_STYLE 'path', %s
))",
	                                                     secret_type, credentials, server.Endpoint(), acl_config));

	auto &fs = FileSystem::GetFileSystem(*con.context);
	S3TestHelper::RequireQueryOk(con, "BEGIN TRANSACTION");
	{
		auto handle = fs.OpenFile(S3TestHelper::S3_PATH, FileFlags::FILE_FLAGS_READ | FileFlags::FILE_FLAGS_DIRECT_IO);
		char byte;
		handle->Read(*con.context, &byte, 1, 0);
		REQUIRE(byte == server.ObjectData()[0]);
	}
	WriteObject(con, 32);
	WriteObject(con, MULTIPART_SIZE);
	REQUIRE(server.UploadedObject().size() == MULTIPART_SIZE);
	WriteObject(con, MULTIPART_SIZE, true);
	REQUIRE(fs.Glob("s3://refresh-bucket/*.bin", FileGlobOptions::ALLOW_EMPTY)->GetAllFiles().size() == 1);
	fs.RemoveFile(S3TestHelper::S3_PATH);
	fs.RemoveFiles({S3TestHelper::S3_PATH, "s3://refresh-bucket/another.bin"});
	S3TestHelper::RequireQueryOk(con, "COMMIT");

	auto observations = server.Observations();
	INFO(MockS3DescribeObservations(observations));
	const bool is_signed = !credentials.empty();
	const bool uses_extra_headers = acl_config == ACL_EXTRA_HEADER;
	bool saw_head = false;
	bool saw_get = false;
	bool saw_list = false;
	bool saw_put = false;
	bool saw_multipart_init = false;
	bool saw_upload_part = false;
	bool saw_multipart_complete = false;
	bool saw_multipart_abort = false;
	bool saw_delete = false;
	bool saw_bulk_delete = false;
	for (const auto &observation : observations) {
		const bool put = observation.method == "PUT" && !observation.part_number.IsValid();
		const bool multipart_init = observation.method == "POST" && StringUtil::Contains(observation.target, "uploads");
		const bool creates_object = put || multipart_init;
		INFO(observation.method << " " << observation.target);
		REQUIRE(MockS3HeaderValues(observation, "x-amz-acl") ==
		        (creates_object ? vector<string> {ACL} : vector<string>()));
		REQUIRE(StringUtil::StartsWith(observation.authorization, "AWS4-HMAC-SHA256") == is_signed);
		REQUIRE(StringUtil::Contains(observation.authorization, ";x-amz-acl;") == (is_signed && creates_object));
		REQUIRE(MockS3HeaderValues(observation, "X-Other").size() == (uses_extra_headers ? 1 : 0));

		const bool list = StringUtil::Contains(observation.target, "list-type=2");
		saw_head |= observation.method == "HEAD";
		saw_get |= observation.method == "GET" && !list;
		saw_list |= observation.method == "GET" && list;
		saw_put |= put;
		saw_multipart_init |= multipart_init;
		saw_upload_part |= observation.method == "PUT" && observation.part_number.IsValid();
		saw_multipart_complete |= observation.method == "POST" && !observation.upload_id.empty();
		saw_multipart_abort |= observation.method == "DELETE" && !observation.upload_id.empty();
		saw_delete |= observation.method == "DELETE" && observation.upload_id.empty();
		saw_bulk_delete |= observation.method == "POST" && StringUtil::Contains(observation.target, "delete");
	}
	REQUIRE(saw_head);
	REQUIRE(saw_get);
	REQUIRE(saw_list);
	REQUIRE(saw_put);
	REQUIRE(saw_multipart_init);
	REQUIRE(saw_upload_part);
	REQUIRE(saw_multipart_complete);
	REQUIRE(saw_multipart_abort);
	REQUIRE(saw_delete);
	REQUIRE(saw_bulk_delete);
}

} // namespace

TEST_CASE("S3 ACL is sent only on the requests that create an object", "[httpfs][s3][acl]") {
	const string client_implementation = GENERATE("curl", "httplib");
	CAPTURE(client_implementation);
	SECTION("ACL secret option") {
		RunACLMatrix(client_implementation, "S3", SIGNED, ACL_OPTION);
	}
	SECTION("ACL option of an AWS secret") {
		RunACLMatrix(client_implementation, "AWS", SIGNED, ACL_OPTION);
	}
	SECTION("ACL secret option without credentials") {
		RunACLMatrix(client_implementation, "S3", UNSIGNED, ACL_OPTION);
	}
	SECTION("x-amz-acl in EXTRA_HTTP_HEADERS") {
		RunACLMatrix(client_implementation, "S3", SIGNED, ACL_EXTRA_HEADER);
	}
	SECTION("x-amz-acl in EXTRA_HTTP_HEADERS without credentials") {
		RunACLMatrix(client_implementation, "S3", UNSIGNED, ACL_EXTRA_HEADER);
	}
}

} // namespace duckdb
