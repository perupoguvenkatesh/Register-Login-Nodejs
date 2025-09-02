const express = require('express')
const bcrypt = require('bcrypt')
const path = require('path')
const {open} = require('sqlite')
const sqlite3 = require('sqlite3')
const jwt = require('jsonwebtoken')
const cors = require('cors')
let dbpath = path.join(__dirname, 'practice.db')
let app = express()

app.use(
  cors({
    methods: 'GET',
    origin: '*',
  }),
)

app.use(express.json())
let db = null

let intializeDbAndServer = async () => {
  try {
    db = await open({
      filename: dbpath,
      driver: sqlite3.Database,
    })
    app.listen(3000, () => {
      console.log('server running at http://localhost:3000/')
    })
  } catch (e) {
    console.log(`DB Error ${e.message}`)
    process.exit(1)
  }
}
intializeDbAndServer()
const validataPassword = password => {
  return password.length > 4
}
function authenticateToken(request, response, next) {
  let jwtToken
  const authHeader = request.headers['authorization']
  if (authHeader !== undefined) {
    jwtToken = authHeader.split(' ')[1]
  }
  if (jwtToken === undefined) {
    response.status(401)
    response.send('Invalid JWT Token')
  } else {
    jwt.verify(jwtToken, 'MY_SECRET_TOKEN', async (error, payload) => {
      if (error) {
        response.status(401)
        response.send('Invalid JWT Token')
      } else {
        next()
      }
    })
  }
}
app.get('/', (request, response) => {
  response.send('Home it is working...')
})

app.post('/register', async (request, response) => {
  const {username, name, password, gender, location} = request.body
  const hashedPassword = await bcrypt.hash(password, 10)
  const selectUserQuery = `
    SELECT
    * 
    FROM
      user
    WHERE username="${username}";`
  let dbUser = await db.get(selectUserQuery)
  if (dbUser === undefined) {
    const createUserQuery = `
    INSERT INTO user(username,name,password,gender,location)
    values(
      "${username}",
      "${name}",
      "${hashedPassword}",
      "${gender}",
      "${location}"
    );`
    if (validataPassword(password)) {
      await db.run(createUserQuery)
      response.send('User created successfully')
    } else {
      response.status(400)
      response.send('Password is too short')
    }
  } else {
    response.status(400)
    response.send('User already exists')
  }
})
//Login mddule...
app.post('/login', async (request, response) => {
  const {username, password} = request.body
  const selectUserQuery = `
    SELECT * 
    FROM
    user
    WHERE
      username="${username}";`
  let dbUser = await db.get(selectUserQuery)
  if (dbUser == undefined) {
    response.status(400)
    response.send('Invalid user')
  } else {
    const isPasswordMatched = await bcrypt.compare(password, dbUser.password)
    if (isPasswordMatched) {
      response.status(200)
      let payload = {
        username: username,
      }
      let jwtToken = jwt.sign(payload, 'MY_SECRET_TOKEN')
      response.send({jwtToken})
      console.log({jwtToken})
    } else {
      response.status(400)
      response.send('Invalid password')
    }
  }
})
//put module
app.put('/change-password', authenticateToken, async (request, response) => {
  const {username, oldPassword, newPassword} = request.body

  const selectUserQuery = `
    SELECT * 
    FROM
    user
    WHERE
      username="${username}";`
  let dbUser = await db.get(selectUserQuery)
  if (dbUser == undefined) {
    response.status(400)
    response.send('Invalid user')
  } else {
    const isPasswordMatched = await bcrypt.compare(oldPassword, dbUser.password)

    if (isPasswordMatched) {
      if (validataPassword(newPassword)) {
        let hashedPassword = await bcrypt.hash(newPassword, 10)
        let updateQuery = `
        UPDATE
        user
        SET
          password="${hashedPassword}";
        WHERE
          username="${username}"`
        await db.run(updateQuery)
        response.send('Password updated')
      } else {
        response.status(400)
        response.send('Password is too short')
      }
    } else {
      response.status(400)
      response.send('Invalid current password')
    }
  }
})

module.exports = app
