ALTER TABLE uploads ADD COLUMN resumable_offset INTEGER
    CHECK (resumable_offset BETWEEN 0 AND file_size);
