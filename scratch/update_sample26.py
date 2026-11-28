import json
import pymongo
from bson import ObjectId

client = pymongo.MongoClient('mongodb://localhost:27017/')
db = client['mini_soar']

with open(r'C:\Users\Admin\.gemini\antigravity\brain\88de04a6-c20f-4605-a99a-e32a848c7cdc\.system_generated\tasks\task-4271.log', 'r', encoding='utf-8') as f:
    url_analysis_data = json.load(f)

db.emailrecords.update_one(
    {'_id': ObjectId('6abe04da422ea01bee017620')},
    {'$set': {'urlAnalysis': url_analysis_data}}
)
print('SUCCESS_UPDATED_SAMPLE_26')
