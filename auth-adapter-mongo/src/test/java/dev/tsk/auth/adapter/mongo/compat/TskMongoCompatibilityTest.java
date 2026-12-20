package dev.tsk.auth.adapter.mongo.compat;

import org.bson.Document;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.index.Index;

import java.util.List;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class TskMongoCompatibilityTest {

    private final TskMongoCompatibility full = new TskFullMongoCompatibility();
    private final TskMongoCompatibility basic = new TskBasicMongoCompatibility();

    private static Index plain() {
        return new Index().on("x", Sort.Direction.ASC);
    }

    @Test
    void fullUsesTheCaseInsensitiveCollation() {
        assertThat(full.equalTo("email", "Pat@x.com").getCollation()).contains(TskFullMongoCompatibility.CASE_INSENSITIVE);
        assertThat(full.equalTo("email", "Pat@x.com").getQueryObject()).containsEntry("email", "Pat@x.com");
        assertThat(full.in("username", List.of("a", "B")).getCollation()).isPresent();
        Document options = full.uniqueIndex("email").getIndexOptions();
        assertThat(options.getBoolean("unique")).isTrue();
        assertThat(options.get("collation")).isNotNull();
    }

    @Test
    void fullUsesPartialAndTtlIndexes() {
        assertThat(full.skipMissing(plain(), "x").getIndexOptions().get("partialFilterExpression")).isNotNull();
        assertThat(full.expiringIndex("expiresAt").getIndexOptions().get("expireAfterSeconds")).isEqualTo(0L);
        assertThat(full.removesExpiredDocuments()).isTrue();
    }

    @Test
    void basicMatchesWithAnAnchoredQuotedCaseInsensitivePattern() {
        Pattern p = (Pattern) basic.equalTo("email", "pat.smith+1@x.com").getQueryObject().get("email");
        assertThat(p.matcher("PAT.SMITH+1@X.COM").matches()).isTrue();
        assertThat(p.matcher("patXsmith+1@x.com").matches()).isFalse();
        assertThat(p.matcher("a-pat.smith+1@x.com").matches()).isFalse();
        assertThat(basic.equalTo("email", "x").getCollation()).isEmpty();
        assertThat(basic.in("username", List.of("Ann", "bob")).getQueryObject().getList("$or", Document.class)).hasSize(2);
        assertThat(TskBasicMongoCompatibility.pattern(null).matcher("").matches()).isTrue();
    }

    @Test
    void basicUsesOnlyPlainAndSparseIndexes() {
        Document unique = basic.uniqueIndex("email").getIndexOptions();
        assertThat(unique.getBoolean("unique")).isTrue();
        assertThat(unique.get("collation")).isNull();
        Document sparse = basic.skipMissing(plain(), "x").getIndexOptions();
        assertThat(sparse.getBoolean("sparse")).isTrue();
        assertThat(sparse.get("partialFilterExpression")).isNull();
        assertThat(basic.expiringIndex("expiresAt").getIndexOptions().get("expireAfterSeconds")).isNull();
        assertThat(basic.removesExpiredDocuments()).isFalse();
    }
}
