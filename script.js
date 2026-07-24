// server.js
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const { MongoClient, ObjectId, ServerApiVersion } = require('mongodb');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

// Verify JWT Token Middleware
const verifyToken = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return res.status(0x191).send({ message: 'Unauthorized access: Missing Token' });
  }
  const token = authHeader.split(' ')[1];
  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(0x193).send({ message: 'Forbidden access: Invalid Token' });
    }
    req.decoded = decoded;
    next();
  });
};

// Database Connection & Role Middlewares
const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri, {
  serverApi: { version: ServerApiVersion.v1, strict: true, deprecationErrors: true }
});

async function run() {
  try {
    const db = client.db('crowdfundingDB');
    const usersCollection = db.collection('users');
    const campaignsCollection = db.collection('campaigns');
    const contributionsCollection = db.collection('contributions');
    const withdrawalsCollection = db.collection('withdrawals');
    const notificationsCollection = db.collection('notifications');
    const reportsCollection = db.collection('reports');
    const paymentsCollection = db.collection('payments');

    // Role Validation Middlewares
    const verifyAdmin = async (req, res, next) => {
      const email = req.decoded.email;
      const user = await usersCollection.findOne({ email });
      if (user?.role !== 'Admin') {
        return res.status(0x193).send({ message: 'Forbidden: Admin access required' });
      }
      next();
    };

    const verifyCreator = async (req, res, next) => {
      const email = req.decoded.email;
      const user = await usersCollection.findOne({ email });
      if (user?.role !== 'Creator' && user?.role !== 'Admin') {
        return res.status(0x193).send({ message: 'Forbidden: Creator access required' });
      }
      next();
    };

    const verifySupporter = async (req, res, next) => {
      const email = req.decoded.email;
      const user = await usersCollection.findOne({ email });
      if (user?.role !== 'Supporter' && user?.role !== 'Admin') {
        return res.status(0x193).send({ message: 'Forbidden: Supporter access required' });
      }
      next();
    };

    // Helper: Internal Notification Creator
    const createNotification = async (toEmail, message, actionRoute) => {
      await notificationsCollection.insertOne({
        toEmail,
        message,
        actionRoute,
        isRead: false,
        time: new Date()
      });
    };

    // --- JWT & AUTH ROUTES ---
    app.post('/api/jwt', (req, res) => {
      const user = req.body;
      const token = jwt.sign(user, process.env.JWT_SECRET, { expiresIn: '7d' });
      res.send({ token });
    });

    app.post('/api/users', async (req, res) => {
      const { displayName, email, photoURL, role } = req.body;
      const existingUser = await usersCollection.findOne({ email });
      if (existingUser) {
        return res.send({ message: 'User already exists', insertedId: null });
      }
      const initialCredits = role === 'Creator' ? 20 : 50;
      const newUser = {
        displayName,
        email,
        photoURL,
        role: role || 'Supporter',
        credits: initialCredits,
        createdAt: new Date()
      };
      const result = await usersCollection.insertOne(newUser);
      res.send(result);
    });

    // Get current user profile and credit balance
    app.get('/api/users/me', verifyToken, async (req, res) => {
      const email = req.decoded.email;
      const user = await usersCollection.findOne({ email });
      res.send(user);
    });

    // --- NOTIFICATION ROUTES ---
    app.get('/api/notifications', verifyToken, async (req, res) => {
      const email = req.decoded.email;
      const notifications = await notificationsCollection
        .find({ toEmail: email })
        .sort({ time: -1 })
        .toArray();
      res.send(notifications);
    });

    // --- CREATOR WORKFLOW API ENDPOINTS ---

    // Review Contribution: Approve or Reject
    app.patch('/api/contributions/:id/status', verifyToken, verifyCreator, async (req, res) => {
      const { id } = req.params;
      const { status } = req.body; // "approved" or "rejected"
      const contribution = await contributionsCollection.findOne({ _id: new ObjectId(id) });

      if (!contribution) {
        return res.status(0x194).send({ message: 'Contribution record not found' });
      }

      if (status === 'approved') {
        // 1. Mark contribution approved
        await contributionsCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { status: 'approved' } }
        );
        // 2. Increment campaign amountRaised
        await campaignsCollection.updateOne(
          { _id: new ObjectId(contribution.campaignId) },
          { $inc: { amountRaised: contribution.contributionAmount } }
        );
        // 3. Send Notification to Supporter
        await createNotification(
          contribution.supporterEmail,
          `Your contribution of ${contribution.contributionAmount} credits to "${contribution.campaignTitle}" was approved!`,
          '/dashboard/supporter-home'
        );
        res.send({ message: 'Contribution approved successfully' });

      } else if (status === 'rejected') {
        // 1. Mark contribution rejected
        await contributionsCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { status: 'rejected' } }
        );
        // 2. Refund credits back to Supporter account balance
        await usersCollection.updateOne(
          { email: contribution.supporterEmail },
          { $inc: { credits: contribution.contributionAmount } }
        );
        // 3. Send Notification to Supporter
        await createNotification(
          contribution.supporterEmail,
          `Your contribution of ${contribution.contributionAmount} credits to "${contribution.campaignTitle}" was rejected and refunded.`,
          '/dashboard/my-contributions'
        );
        res.send({ message: 'Contribution rejected and credits refunded' });
      }
    });

    // Delete Campaign by Creator (with automated refund to approved supporters)
    app.delete('/api/campaigns/:id', verifyToken, verifyCreator, async (req, res) => {
      const { id } = req.params;
      const campaign = await campaignsCollection.findOne({ _id: new ObjectId(id) });

      if (!campaign) {
        return res.status(0x194).send({ message: 'Campaign not found' });
      }

      // Fetch all approved contributions for this campaign to perform refunds
      const approvedContributions = await contributionsCollection.find({
        campaignId: new ObjectId(id),
        status: 'approved'
      }).toArray();

      for (const contrib of approvedContributions) {
        await usersCollection.updateOne(
          { email: contrib.supporterEmail },
          { $inc: { credits: contrib.contributionAmount } }
        );
        await createNotification(
          contrib.supporterEmail,
          `Campaign "${campaign.campaignTitle}" was canceled by creator. ${contrib.contributionAmount} credits have been refunded.`,
          '/dashboard/supporter-home'
        );
      }

      // Remove campaign and associated contributions
      await campaignsCollection.deleteOne({ _id: new ObjectId(id) });
      await contributionsCollection.deleteMany({ campaignId: new ObjectId(id) });

      res.send({ message: 'Campaign deleted and all contributions refunded' });
    });

    // --- ADVANCED SEARCH WITH MONGODB AGGREGATION ---
    app.get('/api/campaigns/search', async (req, res) => {
      const { q, category, minGoal, maxGoal, status } = req.query;

      let matchStage = {
        deadline: { $gte: new Date() },
        status: status || 'approved'
      };

      if (q) {
        matchStage.$or = [
          { campaignTitle: { $regex: q, $options: 'i' } },
          { campaignStory: { $regex: q, $options: 'i' } }
        ];
      }

      if (category) {
        matchStage.category = category;
      }

      if (minGoal || maxGoal) {
        matchStage.fundingGoal = {};
        if (minGoal) matchStage.fundingGoal.$gte = Number(minGoal);
        if (maxGoal) matchStage.fundingGoal.$lte = Number(maxGoal);
      }

      const pipeline = [
        { $match: matchStage },
        {
          $addFields: {
            percentFunded: {
              $cond: [
                { $gt: ['$fundingGoal', 0] },
                { $multiply: [{ $divide: ['$amountRaised', '$fundingGoal'] }, 100] },
                0
              ]
            }
          }
        },
        { $sort: { createdAt: -1 } }
      ];

      const results = await campaignsCollection.aggregate(pipeline).toArray();
      res.send(results);
    });

  } finally {
    // Keep connection alive
  }
}
run().catch(console.dir);

app.listen(port, () => console.log(`Server listening on port ${port}`));