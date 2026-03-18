let userController = require('../controllers/users')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let path = require('path')

let publicKey = fs.readFileSync(path.join(__dirname, '../public.pem'))

module.exports = {
    CheckLogin: async function (req, res, next) {
        try {
            let authHeader = req.headers.authorization;
            if (!authHeader) {
                res.status(401).send({ message: "ban chua dang nhap" })
                return;
            }
            // Hỗ trợ cả "Bearer <token>" lẫn token thẳng
            let token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : authHeader;
            let result = jwt.verify(token, publicKey, { algorithms: ['RS256'] })
            if (result.exp * 1000 < Date.now()) {
                res.status(401).send({ message: "token da het han" })
                return;
            }
            let user = await userController.GetAnUserById(result.id);
            if (!user) {
                res.status(401).send({ message: "ban chua dang nhap" })
                return;
            }
            req.user = user;
            next()
        } catch (error) {
            console.log("CheckLogin error:", error.message)
            res.status(401).send({ message: error.message })
        }
    }
}
