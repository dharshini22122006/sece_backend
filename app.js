const helmet = require('helmet')
const dotenv = require('dotenv')
const jwt = require('jsonwebtoken')//install it and require it,then only it will use it or else we get an error like module not found
const mongoose = require('mongoose')
const bcrypt = require('bcrypt')
const {rateLimit}=require('express-rate-limit')
const express = require("express");
const { title } = require("process");
const cors = require('cors');
const { request } = require('http');
const nodemailer = require('nodemailer')
const app = express();
dotenv.config() //->this will config the dotenv
app.use(cors()) //middleware
app.use(express.json())//whatever value is incoming just convert it into json()
app.use(helmet())
const port=process.env.PORT//retrieve it from the .env file
//in this file
const secretKey=process.env.secretKey //put this inside the .env file
//if the secretkey is exposed then the credentials will be out


//s2-establish a connection
async function connection()//async the function,await the connection
{
    await mongoose.connect(process.env.MONGODB_URL)
    //also the mongodb url is also important ,because someone might connect it to this url,if they know my localhost iP address .
    //connect your server and mongodb database
    //but this is an asynchronous task,then it will return a promise ,so we need to handle it,so must use async,await
    //mongoose provides some methods
    //mongoose.connect(connection_string or url)
    //your express server and mongodb server is connected after the above line
    console.log("MongoDB url :"+process.env.MONGODB_URL)
}

//s3-create a schema
//i created a schema and assigned it to a variable
//--------------------------------------PRODUCT MODEL---------------------------------------------------------------------------------------------
let productSchema = new mongoose.Schema({title:{ //passsing an object to title
    type:String,
    required:true
},price:{
    type:Number,
    required:true
},img:{
    type:String, //image dont have a datatype//but it is just an string url
    required:true
}})
//mongodb automatically creates an id,no need to create it manually

//s4-creating a model
let productModel=mongoose.model('products',productSchema)//now table1 is a model which follows the productSchema with the name products//we have to apply the insertions to this model
//mongoose.model('table_name',schema_variable_name)
//---------------------------------------------------------------------------------------------------------------------------------------------------
//create 
const limiter = rateLimit({
	windowMs: 15 * 60 * 1000, // 15 minutes
	limit: 100, // Limit each IP to 100 requests per `window` (here, per 15 minutes).
	standardHeaders: 'draft-8', // draft-6: `RateLimit-*` headers; draft-7 & draft-8: combined `RateLimit` header
	legacyHeaders: false, // Disable the `X-RateLimit-*` headers.
	ipv6Subnet: 56, // Set to 60 or 64 to be less aggressive, or 52 or 48 to be more aggressive
	// store: ... , // Redis, Memcached, etc. See below.
})

//------------------------------------USER MODEL-------------------------------------------------------------------------------------------------
let userSchema = new mongoose.Schema(
    {
        email:{type:String,required:true},
        password:{type:String,required:true},
        username:{type:String,required:true,unique:true}
    })

let userModel = mongoose.model('users',userSchema)
//------------------------------------API--------------------------------------------------------------------------------------------------------
//api that does the operation
//------------------------------------api-1-------------------------------------------------------------------------
//api-1    store products in the database
app.post('/storeProducts',async (req,res)=>{
    try {

        const {title,price,img}=req.body;//taking from the request body
        let isProduct = productModel.findOne({title,price,img})
        if(isProduct) return res.json({msg:"The Product you are trying to add already exist"})
        let newProduct = {title,price,img}//i will take the same title,same price,same img
        await productModel.create(newProduct)//asynchronous task
        res.status(201).json({msg:"products are added successfully"})//give a message//status code:201

    } catch (error) {//error-error object,that error object have a message method
        res.json({msg:error.message})//if any error occurs ,it creates an error object with a key 'message',the value of the key is an error message
    }
})
//-----------------------------------------api-2-------------------------------------------------------------------
//api-2  registration details
// async function hashing()
// {
//     let userPassword = "Kavin5127"
//     let hashedPassword = await bcrypt.hash(userPassword,10)
//     //let hashedPassword = await bcrypt.hash(userPassword,salting_rounds)
//     console.log(hashedPassword)

// }
app.post('/signup',async (req,res)=>//first time registration logic
    {
        try {
            const {username,email,password}= req.body
            let isUser = await userModel.findOne({username})
            if(isUser) return res.json({msg:"user already exist"})
            let hashedPassword = await bcrypt.hash(password,10);
            await userModel.create({username,email,password:hashedPassword})//dont pass the hashedPassword,but assign the hashed password to the password 
            
            //send a mail to the registered user
            // Debug: Check if env variables are loaded
                console.log('GMAIL_USER:', process.env.GMAIL_USER ? '✓ Loaded' : '✗ Missing');
                console.log('GMAIL_APP_PASSWORD:', process.env.GMAIL_APP_PASSWORD ? '✓ Loaded' : '✗ Missing');

            //step:1:Gmail SMTP configuration
            const transporter = nodemailer.createTransport({
                service:'gmail',
                auth:{
                    user:process.env.GMAIL_USER,
                    pass:process.env.GMAIL_APP_PASSWORD
                }
            })
            //step:2:Email Configuration
            const mailFormat = {
                from:process.env.GMAIL_USER,
                to:email,
                subject:'Registration Successful',
                text:'Hello! Great to see you using our website-Karoke kang',
                html:`<h2>${username} explore more prodcuts using-Karoke<h2>`
            }
            //step:3:send the mail
            transporter.sendMail(mailFormat,(error,info)=>{
                if(error)
                {
                    console.log('Error occured :',error.message)
                }
                else
                {
                    console.log('Email sent Successfully!')
                    console.log('Message ID:',info.messageId)
                    console.log('Response:',info.response)
                }
            })
            res.json({msg:"Registration successful"})
            }
        catch (error) {
            res.json({msg:error.message})
        }
    })
    //userModel.create(username,email,password)//password should not be stored like this openly ,if the db is hacked then password is breached
    //if the details are not present in your db then only you can sign up newly else you will 
    //let newUser = {username,email,password}
//---------------------------------------api-3----------------------------------------------------------------------
//api-3 sign/logic details
app.post('/signin',async (req,res)=>{//login logic
    try {
    const {username,password} = req.body
    let userdetails = await userModel.findOne({username})
    if(!userdetails) return res.json({msg:"user not found"})
    let checkpassword = await bcrypt.compare(password,userdetails.password)
    if(!checkpassword) return res.json({msg:"invalid credentials/username/password is wrong"})
    let payload = {username:username}
    let token = jwt.sign(payload,secretKey,{expiresIn:"1hr"})
    res.json({msg:"login successful",tokenKey:token})
    //if i push this code to github anyone can see the secretKey
    //const secretKey ->from this line
    //if i remove this line and push then i am not able to generate the token
    //there is a package which will solve this issue - use dotenv package
    //dotenv package 


    } catch (error) {
        res.json({msg:error.message})
        
    }
})
//whenver the user login, the token have to be generated and then the token have to be stored in the browser's local storage
//even though the user registers for the first time to an website,the user have to redirected to the login page,after he log's in then a token is created and stored inside broswer's local storage
//jwt.verify() middleware in the server will verify the token is there are not /meaning authenticated user or not
//--------------------------------------------api-4----------------------------------------------------------------
//api-4  fetch all the products
app.get('/seeProducts',async (req,res)=>{
    try {
        let products = await productModel.find();
        res.json({products})
    } catch (error) {
        res.json({msg:error.message})
        
    }
})
//you can't set same route,you can give same route for two api's if it is in two methods like post,get get products,post products
//------------------------------------------api-5------------------------------------------------------------------
//api-5  delete the product
app.delete('/deleteProduct',async (req,res)=>{
    try {
        const {title}=req.body//deletebyid//they dont send id,id is created by mongodb by default//they use _id
        let pro = await productModel.findOne({title});//assign a document to 'pro' which have the _id 
        await productModel.findByIdAndDelete(pro._id)
        res.json({msg:"product is deleted"})

    } catch (error) {
        res.json({msg:error.message})
    }
})
//--------------------------------api-6----------------------------------------------------------------------------
//api-6 update a product
app.put('/updateproduct',async (req,res)=>{
    try {
        const {title,img,price} = req.body
        let pro = productModel.findOne({title,img,price})
        await productModel.findByIdAndUpdate(pro._id,{title,img,price})
        res.json({msg:"product updated"})
    } catch (error) {
        res.json(error.message)
        
    }//have an error//as because finding the exact id is called routing
    //we do it with routedom package
    //because exactly extracting the id is not possible
    //if i know the previous state values then i can find the id exactly and change it.
    //but the admin is sending the data to be changed
    //learn authorization concept so that routing will be fine
    //because you need to know who will access a specific page
    //user cannot access the delete/update products page only admins can access those pages
    

})
//------------------------------------dummy api 1-----------------------------------------------------------------------
//api7-fetch single product
//using routeparam
app.get('/products/:productId',async (req,res)=>{
   let productId = req.params.productId
   let product = await productModel.findById(productId)
   res.json({product})

})
//-------------------------------------dummy api 2-------------------------------------------------------------------------
//api-8 -input using a query param
app.get('/dummy',(req,res)=>{
    //we cannot send data through request body when it is a get request
    //get by title
    //if they send the data through request body then i can take the data using req.body
    //what if they padd through query params
    //const varaible = req.query.variable
    const name=req.query.name
    const age=req.query.age;
    const location=req.query.location;
    //this time they are passing the data through the url itself //meaning using query params
    res.send(`Name is ${name} and age is ${age} and you live in ${location}`)
    //uses question mark like that
})
//----------------------------------------------------------------------------------------------------------------------

app.listen(port,async ()=>
    {
        console.log(`the server is running on ${port}`)
        connection();
        //hashing();
        console.log("secret key :"+process.env.secretKey)
        console.log("Port number:"+ process.env.PORT)
        
    })

//status code
// 200-request successful
// 429-too many request
// 403-authentication error
// 404-page not found error
// 201-new resource is added

//JWT-json web token if the token is stored in the browser then it means that i am an authenticated userModel

//nodemon will automatically restart the server you dont need to run everytime stop it 
//npx-node package executor
//node mailer - used to send emails

//whenever an api is called,first it will go to middleware-middleware logic is right then it will move to that route
//whenever a request comes it will goes to helmet middleware 
//helmet middleware