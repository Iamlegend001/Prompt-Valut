import userModel from "../model/user.model.js";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

const registerUser = async (req, res) => {
  const {
    userName,
    fullName: { firstName, lastName },
    email,
    password,
  } = req.body;

  try {
    const isUserExist = await userModel.findOne({
      $or: [{ userName }, { email }],
    });

    if (isUserExist) {
      return res.status(400).json({ message: "User already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await userModel.create({
      fullName: {
        firstName,
        lastName,
      },
      email,
      userName,
      password: hashedPassword,
    });

    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, {
      expiresIn: "7d",
    });
    res.cookie("token", token);

    res.status(201).json({
      message: "User Created Successfully",
      user: {
        id: user._id,
        fullName: { firstName, lastName },
        email,
      },
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Internal server error" });
  }
};
const loginUser = async (req, res) => {
  const {  userName, email, password } = req.body;

  try {
    const user = await userModel.findOne({
      $or: [{ userName }, { email }],
    });

    const isPasswordValid = bcrypt.compare(password, user.password);

    if (!isPasswordValid) {
      return res.status(400).json({ message: "invalid credential" });
    }
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, {
      expiresIn: "7d",
    });
    res.cookie("token", token);

    res.status(200).json({
      message: "User Login Successfully",
      user:{
        userName,
        email
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Internal server error" });
  }
};

export default { registerUser, loginUser };
