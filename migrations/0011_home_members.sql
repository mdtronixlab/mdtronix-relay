-- 0011: Family members of a home. Each has their own MDtronix account (a row in customers), which the owner of the
-- home adds from the Smart Nivas app. It only tells that person's app where the home is: they still sign in to the
-- home's own Home Assistant. A member is not a customer: no approval, no trial, no voice, no home of their own.

CREATE TABLE home_members (
  member_id    TEXT PRIMARY KEY REFERENCES customers(id),    -- one home per member
  instance     TEXT NOT NULL REFERENCES instances(subdomain),
  created_here INTEGER NOT NULL,                             -- 1 when the owner made this account, and so may set its password
  created_at   INTEGER NOT NULL
);
CREATE INDEX idx_home_members_instance ON home_members(instance);
