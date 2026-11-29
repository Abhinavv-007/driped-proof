ALTER TABLE subject_erasures ADD COLUMN destroyed_generation INTEGER NOT NULL DEFAULT 0;

UPDATE subject_erasures
SET destroyed_generation = dek_generation
WHERE state = 'destroyed';
