// server.js

// 1. ИМПОРТЫ
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const dotenv = require('dotenv');
const cors = require('cors'); 

// Загрузка переменных окружения (ключа MONGO_URI и JWT_SECRET)
dotenv.config();

const app = express();

// ===============================================
// 2. НАСТРОЙКИ MIDDLEWARE И CORS
// ===============================================

// Настройка CORS: разрешаем запросы со всех доменов (*)
app.use(cors({
    origin: '*', 
    methods: 'GET,HEAD,PUT,PATCH,POST,DELETE',
    credentials: true,
}));

// Парсинг JSON-тела для входящих запросов
app.use(express.json());

// ===============================================
// 3. ПОДКЛЮЧЕНИЕ К MONGODB (Использует process.env.MONGO_URI)
// ===============================================

mongoose.connect(process.env.MONGO_URI, {
    useNewUrlParser: true, 
    useUnifiedTopology: true,
}) 
.then(() => {
    console.log('MongoDB успешно подключена.');
})
.catch((err) => {
    // Эта проверка подтвердила, что ваш MONGO_URI работает, если вы увидели 'MongoDB успешно подключена.'
    console.error('КРИТИЧЕСКАЯ ОШИБКА: Ошибка подключения MongoDB:', err);
    process.exit(1); 
});

// ===============================================
// 4. СХЕМА ПОЛЬЗОВАТЕЛЯ
// ===============================================

const UserSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
}, { timestamps: true });

const User = mongoose.model('User', UserSchema);

// ===============================================
// 5. МАРШРУТЫ АУТЕНТИФИКАЦИИ
// ===============================================

// Регистрация пользователя
app.post('/api/auth/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;
        const hashedPassword = await bcrypt.hash(password, 10);
        
        const newUser = new User({
            username,
            email,
            password: hashedPassword,
        });

        await newUser.save();
        
        res.status(201).json({ message: 'Пользователь успешно зарегистрирован.' });

    } catch (error) {
        if (error.code === 11000) {
            return res.status(400).json({ message: 'Пользователь с таким именем или email уже существует.' });
        }
        console.error('Ошибка при регистрации:', error);
        res.status(500).json({ message: 'Внутренняя ошибка сервера.' });
    }
});

// Вход пользователя (Использует process.env.JWT_SECRET)
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email });
        if (!user) {
            return res.status(401).json({ message: 'Неверный email или пароль.' });
        }

        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) {
            return res.status(401).json({ message: 'Неверный email или пароль.' });
        }

        const token = jwt.sign(
            { id: user._id, username: user.username },
            process.env.JWT_SECRET, // Ключ берется из Render
            { expiresIn: '100h' }
        );

        res.status(200).json({ 
            token, 
            username: user.username,
            message: 'Вход успешен.' 
        });

    } catch (error) {
        console.error('Ошибка при входе:', error);
        res.status(500).json({ message: 'Внутренняя ошибка сервера.' });
    }
});

// ===============================================
// 6. СТАРТ СЕРВЕРА
// ===============================================

// Render автоматически предоставляет переменную PORT
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Сервер запущен на порту ${PORT}`));

// ===============================================
// 7. ТЕСТОВЫЙ МАРШРУТ
// ===============================================

app.get('/', (req, res) => {
    res.json({
        message: "Frager Messenger API",
        endpoints: {
            "register": "POST /api/auth/register",
            "login": "POST /api/auth/login",
            "info": "GET / (этот маршрут)",
        }
    });
});


