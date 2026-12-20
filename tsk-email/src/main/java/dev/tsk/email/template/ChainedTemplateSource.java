package dev.tsk.email.template;

import java.util.List;
import java.util.Optional;

/** Asks each source in order; the first template found wins. */
public class ChainedTemplateSource implements TemplateSource {

    private final List<TemplateSource> sources;

    public ChainedTemplateSource(List<TemplateSource> sources) {
        this.sources = List.copyOf(sources);
    }

    @Override
    public Optional<EmailTemplate> find(String key) {
        for (TemplateSource source : sources) {
            Optional<EmailTemplate> found = source.find(key);
            if (found.isPresent()) return found;
        }
        return Optional.empty();
    }
}
