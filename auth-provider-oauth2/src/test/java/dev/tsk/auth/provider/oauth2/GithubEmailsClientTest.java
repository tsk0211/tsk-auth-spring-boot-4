package dev.tsk.auth.provider.oauth2;

import org.junit.jupiter.api.Test;

import java.net.URI;

import static org.assertj.core.api.Assertions.assertThat;

/** The GitHub email client reads the list and never throws: any failure leaves the login unverified. */
class GithubEmailsClientTest {

    @Test
    void readsTheEmailListWithTheBearerToken() throws Exception {
        try (LocalHttp gh = new LocalHttp("/user/emails", 200,
                "[{\"email\":\"o@x.io\",\"verified\":true,\"primary\":true}]")) {
            var emails = GithubEmails.httpClient(URI.create(gh.url("/user/emails"))).fetch("tok");
            assertThat(emails).singleElement().satisfies(e -> assertThat(e).containsEntry("email", "o@x.io"));
            assertThat(gh.authorizations).containsExactly("Bearer tok");
        }
    }

    @Test
    void anErrorStatusBadJsonOrNoServerGiveNoEmails() throws Exception {
        try (LocalHttp gh = new LocalHttp("/user/emails", 403, "{}")) {
            assertThat(GithubEmails.httpClient(URI.create(gh.url("/user/emails"))).fetch("tok")).isEmpty();
        }
        try (LocalHttp gh = new LocalHttp("/user/emails", 200, "not json")) {
            assertThat(GithubEmails.httpClient(URI.create(gh.url("/user/emails"))).fetch("tok")).isEmpty();
        }
        assertThat(GithubEmails.httpClient(URI.create("http://127.0.0.1:1/user/emails")).fetch("tok")).isEmpty();
        assertThat(GithubEmails.httpClient()).isNotNull();
    }

    @Test
    void anInterruptedCallKeepsTheInterruptFlag() throws Exception {
        try (LocalHttp gh = new LocalHttp("/user/emails", 200, "[]")) {
            Thread.currentThread().interrupt();
            try {
                assertThat(GithubEmails.httpClient(URI.create(gh.url("/user/emails"))).fetch("tok")).isEmpty();
                assertThat(Thread.currentThread().isInterrupted()).isTrue();
            } finally {
                Thread.interrupted();
            }
        }
    }
}
