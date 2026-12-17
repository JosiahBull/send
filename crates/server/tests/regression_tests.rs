#![allow(
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    clippy::impl_trait_in_params,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::double_ended_iterator_last,
    reason = "This is an integration test."
)]

mod fixtures;

use fixtures::{Rig, sign_and_encode_nonce};
use ssh_key::{PrivateKey, private::Ed25519Keypair};

fn sanitise_snapshot(snapshot: String) -> String {
    // Some parts of the html file are non-static because they contain timestamps, or custom URL components.
    // find http://127.0.0.1/([a-zA-Z0-9]{8})/file and replace the matching group with the string "DOWNLOAD_ID"
    let snapshot = regex::Regex::new(r"http://127\.0\.0\.1:3000/[a-zA-Z0-9-_=]{8}")
        .unwrap()
        .replace_all(&snapshot, "http://127.0.0.1:3000/DOWNLOAD_ID")
        .to_string();

    // We include some timestamps for uploadedAt and expiresAt, which must be replaced.
    // find: <span class="uploadedAt|expiresAt">([0-9]*?)< and replace it with 1_000_000_000

    regex::Regex::new(r#"<span class="(uploadedAt|expiresAt)">([0-9]*?)<"#)
        .unwrap()
        .replace_all(&snapshot, r#"<span class="$1">1_000_000_000<"#)
        .to_string()
}

/// Checks that a signed upload can be downloaded and is removed from the cache after expiry.
#[tokio::test]
async fn test_successful_download_and_upload() {
    Rig::run(async |rig| {
        // Get a nonce
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let binding = response.text().await.unwrap();
        let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

        // Create a test file to upload
        let test_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(test_file.path(), "Hello, world 123!").unwrap();

        // Upload the file
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "17")
                    .text("expiry_secs", "5")
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if !status.is_success() {
            panic!("Failed to upload file: {}", body);
        }

        let download = reqwest::get(&format!("{}/{}", rig.base(), body.trim_matches('"')))
            .await
            .unwrap();
        let download = download.text().await.unwrap();

        // Create a snapshot
        insta::assert_snapshot!(sanitise_snapshot(download));

        // There should be a single file in the cache directory, containing all of the data.
        let mut files = std::fs::read_dir(rig.cache()).unwrap();
        let file = files.next().unwrap().unwrap();
        let file = std::fs::read(file.path()).unwrap();
        let file = String::from_utf8(file).unwrap();
        insta::assert_snapshot!(file);

        // Download the actual file
        let download = reqwest::get(&format!("{}/{}/file", rig.base(), body.trim_matches('"')))
            .await
            .unwrap();

        let download = download.text().await.unwrap();
        insta::assert_snapshot!(download);

        // Wait for 5 + 5 + 1 second (5 seconds for the file to expire, 5 seconds for the book keeping interval, and 1 second for the server to process the expiry)
        tokio::time::sleep(std::time::Duration::from_secs(11)).await;

        // Ensure the file has been deleted.
        let files = std::fs::read_dir(rig.cache()).unwrap();
        assert!(files.count() == 0);

        // Ensure that anyone attempting to download the file now gets a 404
        let download = reqwest::get(&format!("{}/{}/file", rig.base(), body.trim_matches('"')))
            .await
            .unwrap();
        assert_eq!(download.status(), 404);
        insta::assert_snapshot!(download.text().await.unwrap());

        // Ensure that the download page now returns a 404
        let download = reqwest::get(&format!("{}/{}", rig.base(), body.trim_matches('"')))
            .await
            .unwrap();

        assert_eq!(download.status(), 404);
        insta::assert_snapshot!(download.text().await.unwrap());
    })
    .await;
}

/// Checks that an upload signed with an expired nonce is rejected.
#[tokio::test]
async fn test_that_nonces_expire() {
    Rig::run(async |rig| {
        // Get a nonce
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let binding = response.text().await.unwrap();
        let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

        // Wait for the nonce to expire
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;

        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "17")
                    .text("expiry_secs", "5")
                    .file("file", tempfile::NamedTempFile::new().unwrap().path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        if response.status().as_u16() != 403 {
            panic!(
                "Expected a 403 response, got: {} with body: \n{}",
                response.status(),
                response.text().await.unwrap()
            );
        }
        insta::assert_snapshot!(response.text().await.unwrap());
    })
    .await;
}

/// Checks that an upload exceeding the per-file size limit is rejected.
#[tokio::test]
async fn test_that_large_files_get_rejected() {
    Rig::run(async |rig| {
        // Create a large test file to upload
        let test_file = tempfile::NamedTempFile::new().unwrap();
        let large_content = vec![0_u8; 2 * 1024 * 1024]; // 2 MB file
        std::fs::write(test_file.path(), &large_content).unwrap();

        // Attempt to upload the large file
        // NOTE: the way hyper handles an early response from an upload is not perfect, and often
        // results in broken pipe errors on the clientside. I could not find a way to address this, so
        // adding retries makes this test much more reliable.
        const MAX_RETRIES: usize = 10;
        let mut num_retries = 0;
        let response = {
            loop {
                // Get a nonce
                let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
                    .await
                    .unwrap();

                let binding = response.text().await.unwrap();
                let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

                let response = reqwest::Client::new()
                    .post(format!("{}/api/v1/upload", rig.base()))
                    .header("Authorization", format!("SshSig {}", signed_nonce))
                    .multipart(
                        reqwest::multipart::Form::new()
                            .text("file_name", "large_file.txt")
                            // Lie about file size!
                            .text("file_size", "1")
                            .text("expiry_secs", "5")
                            .file("file", test_file.path())
                            .await
                            .unwrap(),
                    )
                    .send()
                    .await;

                match response {
                    Ok(response) => {
                        break response;
                    }
                    Err(e) => {
                        num_retries += 1;
                        eprintln!(
                            "Failed to upload file, retrying... Attempt: {}/{}",
                            num_retries, MAX_RETRIES
                        );
                        eprintln!("Got error: {}", e);
                        if num_retries >= MAX_RETRIES {
                            panic!("Failed to upload file after {} retries", MAX_RETRIES);
                        }
                    }
                }
            }
        };

        let status = response.status();
        let body = response.text().await.unwrap();
        if status != 413 {
            panic!(
                "Expected a 413 response, got: {} with body: \n{}",
                status, body
            );
        }

        insta::assert_snapshot!(body);
    })
    .await;
}

/// Checks that multiple valid uploads cannot exceed the total cache quota.
#[tokio::test]
async fn test_that_many_files_cannot_exceed_max_size() {
    Rig::run(async |rig| {
        let client = reqwest::Client::new();

        const FILE_SIZE: usize = 1024 * 1024; // 1 MB
        for i in 0..5 {
            // Get a nonce
            let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
                .await
                .unwrap();

            let binding = response.text().await.unwrap();
            let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

            // Create a large test file to upload
            let test_file = tempfile::NamedTempFile::new().unwrap();

            let large_content = vec![0_u8; FILE_SIZE];
            std::fs::write(test_file.path(), &large_content).unwrap();

            // Attempt to upload the large file
            let response = client
                .post(format!("{}/api/v1/upload", rig.base()))
                .header("Authorization", format!("SshSig {}", signed_nonce))
                .multipart(
                    reqwest::multipart::Form::new()
                        .text("file_name", "large_file.txt")
                        // Lie about file size
                        .text("file_size", "1")
                        .text("expiry_secs", "60")
                        .file("file", test_file.path())
                        .await
                        .unwrap(),
                )
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
                .unwrap();

            let status = response.status();
            let body = response.text().await.unwrap();
            if status != 200 {
                panic!("Failed to upload file [{i}/5]: {body}");
            }
        }

        // The next file - even if only 1 byte, should be rejected.
        // Get a nonce
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let binding = response.text().await.unwrap();
        let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

        // Create a 1-byte file to upload.
        const SMALL_FILE_SIZE: usize = 1;
        let test_file = tempfile::NamedTempFile::new().unwrap();
        let content = vec![0_u8; SMALL_FILE_SIZE];
        std::fs::write(test_file.path(), &content).unwrap();

        // Attempt to upload the file
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "small_file.txt")
                    // Lie about file size
                    .text("file_size", "1")
                    .text("expiry_secs", "30")
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if status != 413 {
            panic!(
                "Expected a 413 response, got: {} with body: \n{}",
                status, body
            );
        }
        insta::assert_snapshot!(body);
    })
    .await;
}

/// Checks that signing with a key absent from the configured key source cannot authorize an upload.
#[tokio::test]
async fn test_that_invalid_signing_key_fails() {
    Rig::run(async |rig| {
        // Get a nonce
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let binding = response.text().await.unwrap();
        let wrong_key = PrivateKey::from(Ed25519Keypair::from_seed(&[1; 32]));
        let signed_nonce = sign_and_encode_nonce(&binding, &wrong_key);

        // Create a test file to upload
        let test_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(test_file.path(), "Hello, world 123!").unwrap();

        // Upload the file
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "17")
                    .text("expiry_secs", "5")
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if status != 403 {
            panic!(
                "Expected a 403 response, got: {} with body: \n{}",
                status, body
            );
        }

        insta::assert_snapshot!(body);
    })
    .await;
}

/// Checks that an upload without an Authorization header is rejected.
#[tokio::test]
async fn test_that_missing_auth_fails() {
    Rig::run(async |rig| {
        // Get a nonce
        let _ = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        // Create a test file to upload
        let test_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(test_file.path(), "Hello, world 123!").unwrap();

        // Upload the file
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "17")
                    .text("expiry_secs", "5")
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if status != 400 {
            panic!(
                "Expected a 400 response, got: {} with body: \n{}",
                status, body
            );
        }

        insta::assert_snapshot!(body);
    })
    .await;
}

/// Checks that requesting a missing upload returns the expected not-found page.
#[tokio::test]
async fn test_downloading_non_existent_file() {
    Rig::run(async |rig| {
        // Attempt to download a non-existent file
        let response = reqwest::get(&format!("{}/non_existent_file", rig.base()))
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if status != 400 {
            panic!(
                "Expected a 400 response, got: {} with body: \n{}",
                status, body
            );
        }
        insta::assert_snapshot!(body);

        // Attempt to download a non-existent file with a valid id

        // Try downloading the page
        let response = reqwest::get(&format!("{}/w33rwptc", rig.base()))
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if status != 404 {
            panic!(
                "Expected a 404 response, got: {} with body: \n{}",
                status, body
            );
        }

        // Try downloading the file
        let response = reqwest::get(&format!("{}/w33rwptc/file", rig.base()))
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if status != 404 {
            panic!(
                "Expected a 404 response, got: {} with body: \n{}",
                status, body
            );
        }
    })
    .await;
}

/// Checks that an expired upload is removed from disk and its download page returns 404.
#[tokio::test]
async fn test_downloading_expired_file() {
    Rig::run(async |rig| {
        // Get a nonce
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let binding = response.text().await.unwrap();
        let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

        // Create a test file to upload
        let test_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(test_file.path(), "Hello, world 123!").unwrap();

        // Upload the file
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "17")
                    .text("expiry_secs", "5")
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if !status.is_success() {
            panic!("Failed to upload file: {}", body);
        }

        // Ensure the file is a valid download
        let download = reqwest::get(&format!("{}/{}", rig.base(), body.trim_matches('"')))
            .await
            .unwrap();

        let download = download.text().await.unwrap();
        insta::assert_snapshot!(sanitise_snapshot(download));

        // Wait for 5 + 5 + 1 second (5 seconds for the file to expire, 5 seconds for the book keeping interval, and 1 second for the server to process the expiry)
        tokio::time::sleep(std::time::Duration::from_secs(11)).await;

        // Ensure the file has been deleted.
        let files = std::fs::read_dir(rig.cache()).unwrap();
        assert!(files.count() == 0);

        // Ensure that anyone attempting to download the file now gets a 404
        let download = reqwest::get(&format!("{}/{}/file", rig.base(), body.trim_matches('"')))
            .await
            .unwrap();

        assert_eq!(download.status(), 404);
        insta::assert_snapshot!(download.text().await.unwrap());
    })
    .await;
}

/// Checks that replaying a signed nonce after a successful upload returns HTTP 403.
#[tokio::test]
async fn test_uploading_multiple_times() {
    Rig::run(async |rig| {
        // Get a nonce
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let binding = response.text().await.unwrap();
        let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

        // Create a test file to upload
        let test_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(test_file.path(), "Hello, world 123!").unwrap();

        // Upload the file
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "17")
                    .text("expiry_secs", "5")
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if !status.is_success() {
            panic!("Failed to upload file: {}", body);
        }

        // Upload the file again
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "17")
                    .text("expiry_secs", "5")
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if status != 403 {
            panic!(
                "Expected a 403 response, got: {} with body: \n{}",
                status, body
            );
        }

        insta::assert_snapshot!(body);
    })
    .await;
}

/// Checks that repeated requests return the same download page and file contents.
#[tokio::test]
async fn test_downloading_multiple_times() {
    Rig::run(async |rig| {
        // Get a nonce
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let binding = response.text().await.unwrap();
        let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

        // Create a test file to upload
        let test_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(test_file.path(), "Hello, world 123!").unwrap();

        // Upload the file
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "17")
                    .text("expiry_secs", "5")
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if !status.is_success() {
            panic!("Failed to upload file: {}", body);
        }

        // Download the file multiple times
        for _ in 0..5 {
            let download = reqwest::get(&format!("{}/{}", rig.base(), body.trim_matches('"')))
                .await
                .unwrap();

            let download = download.text().await.unwrap();
            insta::assert_snapshot!(sanitise_snapshot(download));

            // Download the actual file
            let download = reqwest::get(&format!("{}/{}/file", rig.base(), body.trim_matches('"')))
                .await
                .unwrap();

            let status = download.status();
            let download = download.text().await.unwrap();
            if !status.is_success() {
                panic!("Failed to download file: {}", download);
            }

            insta::assert_snapshot!(download);
        }
    })
    .await;
}

/// Checks that an empty upload advertised as one byte is rejected with HTTP 400.
#[tokio::test]
async fn test_uploading_file_with_zero_bytes_len() {
    Rig::run(async |rig| {
        // Get a nonce
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let binding = response.text().await.unwrap();
        let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

        // Create a test file to upload
        let test_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(test_file.path(), "").unwrap();

        // Upload the file
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "1") // Claim to be uploading a 1 byte file
                    .text("expiry_secs", "5")
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();

        if status != 400 {
            panic!(
                "Expected a 400 response, got: {} with body: \n{}",
                status, body
            );
        }

        insta::assert_snapshot!(body);
    })
    .await;
}

/// Checks that an upload requesting a lifetime above the configured maximum is rejected.
#[tokio::test]
async fn test_setting_expiry_too_high_fails() {
    Rig::run(async |rig| {
        // Get a nonce
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let binding = response.text().await.unwrap();
        let signed_nonce = sign_and_encode_nonce(&binding, rig.private_key());

        // Create a test file to upload
        let test_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(test_file.path(), "Hello, world 123!").unwrap();

        // Upload the file
        let response = reqwest::Client::new()
            .post(format!("{}/api/v1/upload", rig.base()))
            .header("Authorization", format!("SshSig {}", signed_nonce))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "hello.txt")
                    .text("file_size", "17")
                    .text("expiry_secs", ((60 * 60 * 24) + 1).to_string()) // 1 day + 1 second
                    .file("file", test_file.path())
                    .await
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();

        if status != 400 {
            panic!(
                "Expected a 400 response, got: {} with body: \n{}",
                status, body
            );
        }

        insta::assert_snapshot!(body);
    })
    .await;
}

/// Checks that nonce requests return HTTP 429 when the bucket is exhausted and recover after refill.
#[tokio::test]
async fn test_that_ratelimiting_works() {
    Rig::run(async |rig| {
        // We should be able to make up to 20 requests, then the 21st should fail.
        for _ in 0..20 {
            // Get a nonce
            let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
                .await
                .unwrap();

            let status = response.status();
            let body = response.text().await.unwrap();
            if !status.is_success() {
                panic!("Failed to get nonce: {}", body);
            }
        }

        // 21st should fail
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let status = response.status();
        let retry_after_header = response.headers().get("retry-after").cloned();
        let body = response.text().await.unwrap();
        if status != 429 {
            panic!(
                "Expected a 429 response, got: {} with body: \n{}",
                status, body
            );
        }

        // Remove any digits from the response.
        let body = regex::Regex::new(r"\d+")
            .unwrap()
            .replace_all(&body, "REMOVED");

        insta::assert_snapshot!(body);

        // wait for the ratelimit to expire
        let retry_after_header = retry_after_header.unwrap();
        let retry_after_header = retry_after_header.to_str().unwrap();
        let retry_after_header = retry_after_header.parse::<u64>().unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(retry_after_header + 1)).await;

        // 7th should succeed
        let response = reqwest::get(&format!("{}/api/v1/nonce", rig.base()))
            .await
            .unwrap();

        let status = response.status();
        let body = response.text().await.unwrap();
        if !status.is_success() {
            panic!("Failed to get nonce: {}", body);
        }
    })
    .await;
}

/// Checks that both social icon URLs return the expected SVG content and media type.
#[tokio::test]
async fn test_that_static_urls_resolve() {
    Rig::run(async |rig| {
        for (path, icon) in [
            ("linkedin.svg", include_str!("../static/linkedin.svg")),
            ("github.svg", include_str!("../static/github.svg")),
        ] {
            let response = reqwest::get(format!("{}/{path}", rig.base()))
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(
                response.headers()[reqwest::header::CONTENT_TYPE],
                "image/svg+xml"
            );
            assert_eq!(response.text().await.unwrap(), icon);
        }
    })
    .await;
}

/// Checks that disconnecting removes the partial upload and restarting preserves the completed download.
#[tokio::test]
async fn interrupted_upload_leaves_only_the_completed_file_after_restart() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    let mut rig = tokio::time::timeout(Duration::from_secs(30), async {
        let mut rig = Rig::persistent().await;
        rig.start().await;
        let pool = sqlx::SqlitePool::connect(&rig.database_url()).await.unwrap();
        let count_uploads =
            || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM uploads").fetch_one(&pool);
        let client = reqwest::Client::new();
        let url = rig.base();
        let port = rig.port();
        let cache = rig.cache();
        let signature = || async {
            let nonce: String = client
                .get(format!("{url}/api/v1/nonce"))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            sign_and_encode_nonce(&nonce, rig.private_key())
        };
        let completed = b"the completed transfer";
        let id: human_friendly_ids::UploadId = client
            .post(format!("{url}/api/v1/upload"))
            .header("Authorization", format!("SshSig {}", signature().await))
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "completed.txt")
                    .text("file_size", completed.len().to_string())
                    .text("expiry_secs", "600")
                    .part("file", reqwest::multipart::Part::bytes(completed.to_vec())),
            )
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(count_uploads().await.unwrap(), 1);

        // Send enough of a valid multipart request for the server to start storing it,
        // but leave the file and multipart body unfinished.
        let mut interrupted = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let multipart_prefix = "--send-test\r\nContent-Disposition: form-data; name=\"file_name\"\r\n\r\ninterrupted.txt\r\n\
            --send-test\r\nContent-Disposition: form-data; name=\"file_size\"\r\n\r\n65536\r\n\
            --send-test\r\nContent-Disposition: form-data; name=\"expiry_secs\"\r\n\r\n600\r\n\
            --send-test\r\nContent-Disposition: form-data; name=\"file\"; filename=\"interrupted.txt\"\r\n\r\n";
        let request = format!(
            "POST /api/v1/upload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: SshSig {}\r\n\
            Content-Type: multipart/form-data; boundary=send-test\r\nContent-Length: 66000\r\n\r\n{multipart_prefix}",
            signature().await,
        );
        interrupted.write_all(request.as_bytes()).await.unwrap();
        interrupted.write_all(&[b'x'; 32768]).await.unwrap();

        let wait_for_cache_files = async |expected| {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let files = std::fs::read_dir(cache)
                        .unwrap()
                        .map(|entry| entry.unwrap().path())
                        .filter(|path| {
                            std::fs::metadata(path).is_ok_and(|meta| expected == 1 || meta.len() > 0)
                        })
                        .count();
                    if files == expected {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("cache should contain the expected files");
        };
        wait_for_cache_files(2).await;
        assert_eq!(
            count_uploads().await.unwrap(),
            1,
            "partial upload must have no database row"
        );

        drop(interrupted);
        wait_for_cache_files(1).await;
        assert_eq!(std::fs::read_dir(cache).unwrap().count(), 1);
        assert_eq!(count_uploads().await.unwrap(), 1);
        pool.close().await;
        rig.stop().await;
        rig.start().await;
        let download = reqwest::get(format!("{url}/{id}/file"))
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(download.as_ref(), completed);
        assert_eq!(std::fs::read_dir(rig.cache()).unwrap().count(), 1);
        rig
    })
    .await
    .expect("upload restart scenario exceeded 30 seconds");
    rig.stop().await;
}

#[tokio::test]
async fn resumes_downloads_with_byte_ranges() {
    use reqwest::{StatusCode, header::*};

    Rig::run(async |rig| {
        let client = reqwest::Client::new();
        let base = rig.base();
        let nonce = client
            .get(format!("{base}/api/v1/nonce"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        let bytes = b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let id: String = client
            .post(format!("{base}/api/v1/upload"))
            .header(
                AUTHORIZATION,
                format!(
                    "SshSig {}",
                    sign_and_encode_nonce(&nonce, rig.private_key())
                ),
            )
            .multipart(
                reqwest::multipart::Form::new()
                    .text("file_name", "resume.txt")
                    .text("file_size", bytes.len().to_string())
                    .text("expiry_secs", "60")
                    .part("file", reqwest::multipart::Part::bytes(bytes.to_vec())),
            )
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let url = format!("{base}/{id}/file");

        let full = client
            .get(&url)
            .header(ACCEPT_ENCODING, "gzip, br")
            .send()
            .await
            .unwrap();
        assert_eq!(full.status(), StatusCode::OK);
        assert_eq!(full.headers()[ACCEPT_RANGES], "bytes");
        assert!(!full.headers().contains_key(CONTENT_ENCODING));
        let etag = full.headers()[ETAG].clone();
        assert_eq!(full.bytes().await.unwrap().as_ref(), bytes);

        for (range, start, end) in [
            ("bytes=10-", 10, 62),
            ("bytes=3-8", 3, 9),
            ("bytes=-5", 57, 62),
            ("bytes=60-999", 60, 62),
        ] {
            let response = client
                .get(&url)
                .header(RANGE, range)
                .header(IF_RANGE, &etag)
                .header(ACCEPT_ENCODING, "gzip, br")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT, "{range}");
            assert_eq!(
                response.headers()[CONTENT_RANGE],
                format!("bytes {start}-{}/62", end - 1)
            );
            assert_eq!(
                response.headers()[CONTENT_LENGTH],
                (end - start).to_string()
            );
            assert!(!response.headers().contains_key(CONTENT_ENCODING));
            assert_eq!(response.bytes().await.unwrap().as_ref(), &bytes[start..end]);
        }

        let response = client
            .get(&url)
            .header(RANGE, "bytes=62-")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(response.headers()[CONTENT_RANGE], "bytes */62");

        let response = client
            .get(&url)
            .header(RANGE, "bytes=10-")
            .header(IF_RANGE, "\"old\"")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.bytes().await.unwrap().as_ref(), bytes);

        let response = client
            .head(&url)
            .header(RANGE, "bytes=10-")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_LENGTH], "62");
        assert!(response.bytes().await.unwrap().is_empty());
    })
    .await;
}
