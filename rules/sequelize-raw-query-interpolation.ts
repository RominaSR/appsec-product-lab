// Test file for the rule: each "ruleid" line must be flagged, each "ok" line must not.

function vulnerableLogin (req: any) {
  // ruleid: sequelize-raw-query-interpolation
  return models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email}'`, { plain: true })
}

function vulnerableSearch (criteria: string) {
  // ruleid: sequelize-raw-query-interpolation
  return sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${criteria}%'`)
}

function safeBind (req: any) {
  // ok: sequelize-raw-query-interpolation
  return models.sequelize.query('SELECT * FROM Users WHERE email = $email', { bind: { email: req.body.email } })
}

function safeOrm (req: any) {
  // ok: sequelize-raw-query-interpolation
  return UserModel.findOne({ where: { email: req.body.email } })
}

function constantTemplate () {
  // ok: sequelize-raw-query-interpolation
  return sequelize.query(`SELECT COUNT(*) FROM Products`)
}
