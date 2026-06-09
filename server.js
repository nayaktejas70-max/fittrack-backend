const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const app = express();

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('FATAL: JWT_SECRET env var is required');
  process.exit(1);
}

// ==================== MIDDLEWARE (app-level) ====================

app.use(
  cors({
    origin: process.env.CLIENT_ORIGIN || 'http://localhost:3000',
  })
);
app.use(express.json({ limit: '64kb' }));

const writeLimiter = rateLimit({ windowMs: 60 * 1000, max: 60 });

// ==================== DB CONNECTION ====================

mongoose
  .connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/fittrack')
  .then(() => console.log('MongoDB connected'))
  .catch((err) => {
    console.error('MongoDB connection error:', err.message);
    process.exit(1);
  });

// ==================== SCHEMAS ====================

const UserSchema = new mongoose.Schema({
  userId: { type: String, unique: true, required: true },
  name: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
  followers: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  following: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
});

const WorkoutSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  exercise: { type: String, required: true },
  reps: { type: Number, min: 0 },
  sets: { type: Number, min: 0 },
  weight: { type: Number, min: 0 },
  date: { type: Date, default: Date.now },
  notes: String,
  isPublic: { type: Boolean, default: false },
});

const WeightEntrySchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  weight: { type: Number, required: true, min: 0 },
  date: { type: Date, default: Date.now },
  height: { type: Number, min: 0 }, // inches, optional, for BMI
});

const User = mongoose.model('User', UserSchema);
const Workout = mongoose.model('Workout', WorkoutSchema);
const WeightEntry = mongoose.model('WeightEntry', WeightEntrySchema);

// ==================== AUTH ====================
// A token is issued at /user/create. Clients send: Authorization: Bearer <token>.
// req.user is the full user doc; req.uid is its ObjectId. We never trust a
// client-supplied identity header.

const auth = async (req, res, next) => {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Auth token required' });

    const payload = jwt.verify(token, JWT_SECRET);
    const user = await User.findById(payload.uid);
    if (!user) return res.status(401).json({ error: 'Invalid token' });

    req.user = user;
    req.uid = user._id;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
};

const isValidId = (id) => mongoose.isValidObjectId(id);

// Generic error responder: log details, never leak them to the client.
const fail = (res, err) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
};

// ==================== USER ROUTES ====================

app.post('/user/create', writeLimiter, async (req, res) => {
  try {
    const { userId, name } = req.body;
    if (!userId || !name) {
      return res.status(400).json({ error: 'userId and name required' });
    }

    let user = await User.findOne({ userId });
    if (!user) {
      user = await User.create({ userId, name });
    }

    const token = jwt.sign({ uid: user._id.toString() }, JWT_SECRET, { expiresIn: '30d' });

    res.status(201).json({
      token,
      user: { id: user._id, userId: user.userId, name: user.name },
    });
  } catch (err) {
    fail(res, err);
  }
});

app.get('/user/:userId', async (req, res) => {
  try {
    const user = await User.findOne({ userId: req.params.userId });
    if (!user) return res.status(404).json({ error: 'User not found' });

    res.json({
      id: user._id,
      userId: user.userId,
      name: user.name,
      followers: user.followers.length,
      following: user.following.length,
    });
  } catch (err) {
    fail(res, err);
  }
});

app.put('/user/name', auth, async (req, res) => {
  try {
    const { name } = req.body;
    if (!name) return res.status(400).json({ error: 'Name required' });

    req.user.name = name;
    await req.user.save();
    res.json({ user: { id: req.user._id, userId: req.user.userId, name: req.user.name } });
  } catch (err) {
    fail(res, err);
  }
});

app.get('/user/profile', auth, async (req, res) => {
  try {
    res.json({
      id: req.user._id,
      userId: req.user.userId,
      name: req.user.name,
      followers: req.user.followers.length,
      following: req.user.following.length,
    });
  } catch (err) {
    fail(res, err);
  }
});

// ==================== WORKOUT ROUTES ====================

app.post('/workouts', auth, writeLimiter, async (req, res) => {
  try {
    const { exercise, reps, sets, weight, notes, isPublic } = req.body;
    if (!exercise) return res.status(400).json({ error: 'Exercise name required' });

    const workout = await Workout.create({
      userId: req.uid,
      exercise,
      reps,
      sets,
      weight,
      notes,
      isPublic: Boolean(isPublic),
    });
    res.status(201).json(workout);
  } catch (err) {
    fail(res, err);
  }
});

app.get('/workouts', auth, async (req, res) => {
  try {
    const workouts = await Workout.find({ userId: req.uid }).sort({ date: -1 });
    res.json(workouts);
  } catch (err) {
    fail(res, err);
  }
});

app.get('/workouts/:exerciseName', auth, async (req, res) => {
  try {
    const workouts = await Workout.find({
      userId: req.uid,
      exercise: req.params.exerciseName,
    }).sort({ date: -1 });
    res.json(workouts);
  } catch (err) {
    fail(res, err);
  }
});

app.delete('/workouts/:id', auth, async (req, res) => {
  try {
    if (!isValidId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid workout id' });
    }
    // Scope the delete to the owner in a single atomic query.
    const result = await Workout.findOneAndDelete({ _id: req.params.id, userId: req.uid });
    if (!result) return res.status(404).json({ error: 'Workout not found' });
    res.json({ message: 'Workout deleted' });
  } catch (err) {
    fail(res, err);
  }
});

// ==================== WEIGHT & BMI ROUTES ====================

app.post('/weight', auth, writeLimiter, async (req, res) => {
  try {
    const { weight, height } = req.body;
    if (weight === undefined || weight === null) {
      return res.status(400).json({ error: 'Weight required' });
    }
    const entry = await WeightEntry.create({ userId: req.uid, weight, height });
    res.status(201).json(entry);
  } catch (err) {
    fail(res, err);
  }
});

app.get('/weight', auth, async (req, res) => {
  try {
    const entries = await WeightEntry.find({ userId: req.uid }).sort({ date: -1 });
    res.json(entries);
  } catch (err) {
    fail(res, err);
  }
});

const getBMIEmoji = (bmi) => {
  if (bmi < 18.5) return '📉';
  if (bmi < 25) return '✅';
  if (bmi < 30) return '⚠️';
  return '💪';
};

app.get('/weight/stats', auth, async (req, res) => {
  try {
    // Newest first.
    const entries = await WeightEntry.find({ userId: req.uid }).sort({ date: -1 });
    if (entries.length === 0) {
      return res.json({ currentWeight: null, weightChange: null, totalEntries: 0, bmiEmoji: null });
    }

    const currentWeight = entries[0].weight;
    // Change since the immediately previous entry (or 0 if only one).
    const weightChange = entries.length > 1 ? currentWeight - entries[1].weight : 0;

    // Use the most recent entry that actually has a height.
    const withHeight = entries.find((e) => e.height);
    let bmiEmoji = null;
    if (withHeight) {
      const bmi = (currentWeight / (withHeight.height * withHeight.height)) * 703;
      bmiEmoji = getBMIEmoji(bmi);
    }

    res.json({ currentWeight, weightChange, totalEntries: entries.length, bmiEmoji });
  } catch (err) {
    fail(res, err);
  }
});

// ==================== PROGRESS TRACKING ====================

app.get('/progress/pr/:exerciseName', auth, async (req, res) => {
  try {
    const top = await Workout.findOne({
      userId: req.uid,
      exercise: req.params.exerciseName,
    }).sort({ weight: -1, date: -1 });

    if (!top) return res.json({ pr: null, date: null });
    res.json({
      exercise: req.params.exerciseName,
      pr: top.weight,
      reps: top.reps,
      sets: top.sets,
      date: top.date,
    });
  } catch (err) {
    fail(res, err);
  }
});

app.get('/progress/streak', auth, async (req, res) => {
  try {
    const workouts = await Workout.find({ userId: req.uid }).sort({ date: -1 });

    // Collapse to unique calendar days, newest first.
    const days = [...new Set(workouts.map((w) => new Date(w.date).toDateString()))]
      .map((d) => new Date(d))
      .sort((a, b) => b - a);

    let streak = 0;
    const MS_PER_DAY = 1000 * 60 * 60 * 24;
    const today = new Date(new Date().toDateString());

    for (let i = 0; i < days.length; i++) {
      const expected = new Date(today.getTime() - i * MS_PER_DAY);
      if (days[i].getTime() === expected.getTime()) {
        streak++;
      } else {
        break;
      }
    }

    res.json({ streak, totalWorkouts: workouts.length });
  } catch (err) {
    fail(res, err);
  }
});

// ==================== SOCIAL FEATURES ====================

app.post('/users/:targetUserId/follow', auth, async (req, res) => {
  try {
    const { targetUserId } = req.params;
    if (!isValidId(targetUserId)) return res.status(400).json({ error: 'Invalid user id' });
    if (req.uid.toString() === targetUserId) {
      return res.status(400).json({ error: 'Cannot follow yourself' });
    }

    const targetUser = await User.findById(targetUserId);
    if (!targetUser) return res.status(404).json({ error: 'User not found' });

    // Atomic, dedup-safe updates.
    await User.updateOne({ _id: req.uid }, { $addToSet: { following: targetUserId } });
    await User.updateOne({ _id: targetUserId }, { $addToSet: { followers: req.uid } });

    res.json({ message: 'Following user' });
  } catch (err) {
    fail(res, err);
  }
});

app.post('/users/:targetUserId/unfollow', auth, async (req, res) => {
  try {
    const { targetUserId } = req.params;
    if (!isValidId(targetUserId)) return res.status(400).json({ error: 'Invalid user id' });

    await User.updateOne({ _id: req.uid }, { $pull: { following: targetUserId } });
    await User.updateOne({ _id: targetUserId }, { $pull: { followers: req.uid } });

    res.json({ message: 'Unfollowed user' });
  } catch (err) {
    fail(res, err);
  }
});

app.get('/users/:userId/public-workouts', async (req, res) => {
  try {
    const { userId } = req.params;
    if (!isValidId(userId)) return res.status(400).json({ error: 'Invalid user id' });

    const workouts = await Workout.find({ userId, isPublic: true }).sort({ date: -1 });
    res.json(workouts);
  } catch (err) {
    fail(res, err);
  }
});

app.get('/users/:userId/followers', async (req, res) => {
  try {
    const { userId } = req.params;
    if (!isValidId(userId)) return res.status(400).json({ error: 'Invalid user id' });

    const user = await User.findById(userId).populate('followers', 'name');
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json({ followers: user.followers });
  } catch (err) {
    fail(res, err);
  }
});

// ==================== SERVER START ====================

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`FitTrack Backend running on port ${PORT}`);
});

module.exports = app;