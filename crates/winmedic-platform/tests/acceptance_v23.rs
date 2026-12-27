use winmedic_platform::open_external_url;

#[test]
fn open_external_url_rejects_disallowed_schemes_and_characters() {
    let invalid_urls = [
        "",
        "http://github.com/ImNotJavad/WinMedic",
        "file:///C:/Windows/System32/cmd.exe",
        "javascript:alert(1)",
        "https://github.com/ImNotJavad/WinMedic\"--evil",
        "https://github.com/ImNotJavad/WinMedic'test",
        "https://github.com/ImNotJavad/WinMedic<script>",
        "https://github.com/ImNotJavad/WinMedic>out",
        "https://github.com/ImNotJavad/WinMedic\nSet-Cookie:a=b",
        "https://github.com/ImNotJavad/WinMedic\r\n",
        "https://user@github.com/ImNotJavad/WinMedic",
        "https://github.com/ImNotJavad/WinMedic with spaces",
    ];

    for url in invalid_urls {
        let res = open_external_url(url);
        assert!(
            res.is_err(),
            "open_external_url unexpectedly accepted invalid URL: {url:?}"
        );
    }
}
