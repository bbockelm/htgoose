-- +goose Up
-- +goose StatementBegin

-- SLURM (and any scheduler with accounting enabled) requires the
-- submitter to charge the job against a specific account. Empty
-- means "don't pass -A / --account"; sites without accounting are
-- fine with that.
ALTER TABLE factory_target_shapes ADD COLUMN account TEXT NOT NULL DEFAULT '';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE factory_target_shapes DROP COLUMN account;
-- +goose StatementEnd
