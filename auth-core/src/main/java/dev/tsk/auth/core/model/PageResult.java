package dev.tsk.auth.core.model;

import java.util.List;

/**
 * A simple page of results, used by paged port methods like
 * {@link dev.tsk.auth.core.port.UserStore#findAll(int, int, String)}.
 *
 * @param items the rows on this page
 * @param page  zero-based page index
 * @param size  requested page size
 * @param total total number of matching rows across all pages
 */
public record PageResult<T>(List<T> items, int page, int size, long total) {

    public int totalPages() {
        return size <= 0 ? 0 : (int) Math.ceil((double) total / size);
    }
}
