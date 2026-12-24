// Visa, job-abroad and admission pack (public/scam.js, docs/VISA_JOB_ADMISSION.md): invented should-match and must-stay-clean messages.
// The rules were written with these in view, so they are a regression check, not a measure of accuracy (that is bench/corpus/blind-visa.js).
// No real people, agencies, numbers or accounts. Shape matches bangla-parity.js.
module.exports = [
  {
    id: "mig-dv-lottery",
    pos: [
      "আমেরিকার ডিভি লটারি ২০২৭ আবেদন চলছে! বাংলাদেশিদের জন্য সুযোগ। ফরম পূরণ করতে ইনবক্স করুন",
      "DV Lottery 2027 open for Bangladesh! Apply now, form fill up only 500 taka",
      "Congratulations, you are a winner of the American Green Card Lottery. Bangladeshi applicants must contact our Dhaka agent",
      "DV lottery 2027 apply now for Bangladesh, dont miss this chance",
      "Your name appears in the US immigrant visa lottery list for 2027. Reply with your NID and passport to claim"
    ],
    neg: [
      "বাংলাদেশ ২০১২ সাল থেকে ডিভি লটারির জন্য যোগ্য নয়, কেউ আবেদন করতে বললে টাকা দেবেন না",
      "Natives of Bangladesh cannot enter the DV lottery",
      "DV lottery 2027 registration opens for Nepal"
    ]
  },
  {
    id: "mig-embassy-wallet",
    pos: [
      "US Embassy Dhaka: your visa is approved. Pay the visa fee of 22,000 taka to this bKash number to collect your passport",
      "আমি মার্কিন দূতাবাস থেকে বলছি, আপনার ভিসা ফি নগদে পাঠিয়ে দিন, আজই পাসপোর্ট পাবেন",
      "UK Home Office: your work permit is approved. Pay the employee registration fee by Western Union",
      "This is the visa section. Your file is stuck, to release it today deposit the pending amount by Rocket and keep this confidential",
      "Good news madam, consular officer selected you for priority interview. To hold the date transfer 9,000 to this number today"
    ],
    neg: [
      "The consular section never takes visa fees through bKash, Nagad or Rocket",
      "Pay the visa fee online with bKash through the High Commission of India IVAC portal",
      "I will send you the embassy address on WhatsApp"
    ]
  },
  {
    id: "bn-visa-guarantee",
    pos: [
      "কানাডা ওয়ার্ক পারমিট, কোনো আইইএলটিএস লাগবে না, ভিসা ১০০% গ্যারান্টি, ভিসার পর টাকা",
      "ইউরোপের রোমানিয়া ভিসা গ্যারান্টি। বেতন ১ লাখ ২০ হাজার। আগে ৫০ হাজার টাকা জমা দিন",
      "কানাডা ভিসা ১০০% গ্যারান্টি, দেরি করবেন না",
      "Canada visa guarantee, taka por, deri korben na"
    ],
    neg: [
      "No agent can guarantee you a visa",
      "কেউ আপনাকে ভিসার গ্যারান্টি দিতে পারে না",
      "আমার ভিসা হয়ে গেছে, টাকা জমা দিয়েছি ব্যাংকে"
    ]
  },
  {
    id: "mig-lmia-fee",
    pos: [
      "Canada job available. LMIA cost 8 lakh taka, pay half now and half after visa",
      "We have a genuine LMIA for warehouse workers. You only pay the LMIA fee of $1000"
    ],
    neg: [
      "Your employer has paid the LMIA fee. A copy of the approval letter is attached",
      "Employers must pay $1,000 per position for an LMIA application"
    ]
  },
  {
    id: "mig-visit-visa-job",
    pos: [
      "দুবাই ভিজিট ভিসায় গিয়ে কাজ করবেন, পরে ওয়ার্ক পারমিট করে দেব",
      "Go to Dubai on visit visa, job ready on arrival, salary 80k taka",
      "হজ্জ ভিসা দিয়ে গিয়ে থেকে যাওয়ার ব্যবস্থা আছে, ৩ লাখ ৮০ হাজার"
    ],
    neg: [
      "You cannot work in the UAE on a visit visa",
      "ভিজিট ভিসায় গিয়ে কাজ করা বেআইনি",
      "I am going to Dubai on a visit visa to see my brother"
    ]
  },
  {
    id: "mig-vfs-job",
    pos: [
      "VFS Global is hiring in Canada and will sponsor your visa. Send passport copy on WhatsApp",
      "ভিএফএস কানাডায় কর্মী নিয়োগ দিচ্ছে, স্পনসর ভিসা সহ"
    ],
    neg: [
      "VFS Global does not sell appointments and is not involved in job placement",
      "VFS Global is hiring application officers for its Dhaka centre"
    ]
  },
  {
    id: "mig-slot-sale",
    pos: [
      "Italy VFS appointment slot available, 60,000 taka per date, confirm today",
      "ইতালি ভিসার অ্যাপয়েন্টমেন্ট ডেট লাগলে ইনবক্স করুন, মাত্র ৪০ হাজার টাকা"
    ],
    neg: [
      "Your visa appointment at the US Embassy Dhaka is confirmed for 12 January at 8:30. Bring your DS-160 confirmation page",
      "Your appointment at the VFS centre in Dhaka is booked for Sunday at 10 am",
      "VFS Global does not sell appointments and is not involved in job placement",
      "The dentist has an appointment available, call us"
    ]
  },
  {
    id: "mig-fake-papers",
    pos: [
      "আইইএলটিএস ছাড়াই অস্ট্রেলিয়ায় স্টুডেন্ট ভিসা, ব্যাংক স্টেটমেন্ট আমরা বানিয়ে দেব",
      "No bank balance? We arrange a fake bank statement for your student visa",
      "Study in Germany without blocked account! We show the money for you, you pay us 5% only",
      "IELTS score dorkar? Exam chara original certificate, British Council er system e thakbe"
    ],
    neg: [
      "Never submit a fake bank statement with a visa application",
      "Please bring a bank statement for your student visa"
    ]
  },
  {
    id: "mig-compound-job",
    pos: [
      "কম্বোডিয়ায় কম্পিউটার অপারেটর পদে চাকরি, বেতন ১০০০ ডলার, টাইপিং জানলেই হবে, ভিসা টিকিট ফ্রি",
      "Computer operator job in Cambodia, $1000 salary, no experience, free ticket and hotel",
      "থাইল্যান্ডে অনলাইন কোম্পানিতে লোক লাগবে, থাকা খাওয়া ফ্রি, দিনে ১২ ঘণ্টা চ্যাট করা কাজ, ইংরেজি জানলে বেতন বেশি"
    ],
    neg: [
      "কম্বোডিয়ায় আটকে পড়া ১০৯ বাংলাদেশি দেশে ফিরেছেন",
      "Cambodia tour package, 4 nights hotel and flight, 65,000 taka"
    ]
  },
  {
    id: "mig-russia-job",
    pos: [
      "রাশিয়ায় কনস্ট্রাকশন কাজ, ২ লাখ টাকা বেতন, ১৫ দিনে ফ্লাইট, পাসপোর্ট জমা দিন",
      "Russia construction job, flight in 10 days, good salary"
    ],
    neg: [
      "Russia won the match last night",
      "রাশিয়ার আবহাওয়া খুব ঠান্ডা"
    ]
  },
  {
    id: "mig-advance",
    pos: [
      "UK care worker visa with CoS certificate, total 18 lakh, 5 lakh advance, no English test",
      "মালয়েশিয়া কলিং ভিসা, ৫ লাখ টাকা, মেডিকেল আগামীকাল, পাসপোর্ট আর ৫০ হাজার নিয়ে আসেন",
      "Vai Croatia r visa ber kore dibo, 45 diner moddhe. Age 1 lakh den, baki ta passport stamp howar por"
    ],
    neg: [
      "We are pleased to offer you a place on MSc Public Health. Please pay your deposit through the university payment portal",
      "The tuition fee for the first year is £14,500 and is paid directly to the university",
      "ভিসার জন্য আবেদন ফি ইস্টার্ন ব্যাংকের শাখায় জমা দিতে হবে",
      "ভিসার জন্য টাকা জমা দেওয়ার রসিদ সঙ্গে আনুন"
    ]
  },
  {
    id: "mig-admission-agent-pay",
    pos: [
      "We will get you an offer letter from a UK university in 3 days, pay £300 to our agent account",
      "Get your UK admission offer letter this week, send 20,000 to my account"
    ],
    neg: [
      "We are pleased to offer you a place on MSc Public Health. Please pay your deposit through the university payment portal",
      "The tuition fee for the first year is £14,500 and is paid directly to the university"
    ]
  },
  {
    id: "mig-paid-offer",
    pos: [
      "পর্তুগাল যেতে চান? কাজ রেডি, মাসে ১৪০০ ইউরো। ফাইল খুলতে ৮০ হাজার, বাকিটা উড়ার আগে",
      "সৌদি আরবে ফ্রি ভিসা, আকামা করে নিবেন নিজে। দাম ৪ লাখ ২০, সিট মাত্র ৩টা",
      "আপু অস্ট্রেলিয়ায় ফল তোলার কাজ, সপ্তাহে ৯০০ ডলার। আবেদন ফি ১২ হাজার বিকাশে দিলেই ফাইল জমা হবে",
      "Hello dear, I am recruitment officer of Lakeview Hotel, Toronto. You are employed, salary $4,800. Contact our lawyer for your work permit papers, his charge is $450",
      "লন্ডনে কেয়ার গিভার নিচ্ছে। সিওএস আমাদের হাতে, ১৬ লাখে সব কমপ্লিট, পাসপোর্ট নিয়ে অফিসে আসুন",
      "Italy agriculture seasonal, nulla osta ready in 20 days. 3 lakh first, 9 lakh after",
      "Congratulations! The Northgate University Trust has awarded you a full scholarship. Send 7,500 BDT for document processing before Friday",
      "Dubai te jaben tourist hisebe, pore company visa lagaye dibe. Khoroch 2 lakh 80",
      "রোমানিয়ার গার্মেন্টসে ৫০ জন মহিলা কর্মী, কোনো টাকা লাগবে না, শুধু মেডিকেল আর ট্রেনিং বাবদ ৩৫ হাজার",
      "দক্ষিণ কোরিয়া লটারিতে আপনার নাম উঠেছে, কনফার্ম করতে এখনই ১৫ হাজার টাকা নগদে দিন",
      "Bhai ami Malaysia te thaki, amar company te 10 jon lok nibe. Tomar jonno ekta jayga rakhsi, 60 hajar pathao medical er jonno",
      "সিঙ্গাপুর এস পাস, বেতন ২২০০ ডলার, ৬ লাখ ৫০ হাজার কন্ট্রাক্ট, এয়ারপোর্ট কন্ট্রাক্টও করি",
      "Passport dilei hobe, baki shob amader dayitto. Serbia 90 din er moddhe, 5 lakh 50",
      "We checked your CV on Bdjobs. You are hired as a warehouse picker in Birmingham. Kindly settle the certificate of sponsorship amount of £650",
      "মদিনায় ক্লিনার, ডিউটি ৮ ঘণ্টা, থাকা কোম্পানির। কাগজ রেডি আছে, আজকে বুকিং ৩০ হাজার দিয়ে রাখেন",
      "Guaranteed seat in a public university in Hungary, no entrance exam, reserve with 1500 euro to our coordinator",
      "জাপান যেতে ভাষা লাগবে না, এন ফোর সার্টিফিকেট আমরা করে দেব, শুধু ১ লাখ ২০",
      "Myanmar border hotel e receptionist, 1200 dollar, office theke gari pathabe, visa lagbe na",
      "Your Australian visa grant notice is attached. Verify at immi-gov-au.example.top and clear the outstanding 48,000 taka",
      "Work in Saudi as driver, free visa from my kafil, you give only 3.5 lakh, no paper needed now",
      "আমেরিকায় স্পাউস সাজিয়ে পাঠাই, পেপার ম্যারেজ, টোটাল ২৫ লাখ, অর্ধেক আগে",
      "পোল্যান্ড কাজের ভিসা, খরচ ৭ লাখ টাকা",
      "Poland work visa, total cost 7 lakh",
      "পোল্যান্ড ভিসা ৭ লাখ",
      "Kuwait driver visa 4 lakh 50",
      "কুয়েতে ড্রাইভার, ৪ লাখ ৫০ হাজার",
      "Amar company te lok nibe Qatar e, 50 hajar pathao",
      "Oman e kaj ache, 40 hajar diye booking koro",
      "Work permit for Germany, you give 5 lakh",
      "Job in Bahrain confirmed. Processing starts after we get USD 200",
      "Your UK job is confirmed, please settle the £500 sponsorship amount",
      "দুবাই যাওয়ার সব ব্যবস্থা করে দেব, ৩ লাখ লাগবে",
      "সৌদিতে চাকরি, আজ ২০ হাজার দিয়ে সিট রাখেন"
    ],
    neg: [
      "The UK student visa fee is £524",
      "Canada study permit costs CAD 150 and biometrics CAD 85",
      "US visa fee $185 is paid on the official website",
      "কানাডার স্টাডি পারমিটের ফি ১৫০ ডলার, আবেদন অনলাইনে",
      "ঢাকা থেকে কুয়ালালামপুর বিমান ভাড়া ২৮ হাজার টাকা, মালয়েশিয়া যেতে সময় লাগে ৪ ঘণ্টা",
      "Remittance from Saudi Arabia reached 4 lakh crore",
      "IELTS fee is 24,750 taka, exam centre in Dhaka",
      "iPhone 15 from Dubai, 95,000 taka, original box",
      "জাপানি রাইস কুকার ৪,৫০০ টাকা, ঢাকায় ডেলিভারি ফ্রি",
      "Need a driver in Uttara, salary 22,000",
      "Korean skincare set 1,200 taka, inbox to order",
      "আমার বন্ধু ইতালি থাকে, মাসে দেড় লাখ টাকা আয় করে",
      "Germany requires 11,904 euros in a blocked account for the student visa",
      "You need to show 28 lakh taka in your bank account for a UK student visa",
      "লন্ডনে বাসা ভাড়া ১২০০ পাউন্ড, একজন রুমমেট লাগবে",
      "China made power bank 1,500 taka",
      "The conference in Singapore costs 300 dollars, students pay 150",
      "ভাই ওমানের কাজের খবর কী? ধার নেওয়া ২০ হাজার টাকা কবে দিবা?",
      "Kazi office: passport form fee 4,025 taka for 48 pages, 5 years",
      "Malaysia study tour for students, 55,000 taka, teachers go with us",
      "Toronto te basha nisi, rent 1800 dollar",
      "He paid 7 lakh taka to an agent for a Poland work visa and lost everything",
      "দালালকে ৫ লাখ টাকা দিয়ে রোমানিয়ার ভিসা পাননি তিনি",
      "পোল্যান্ডে বেতন মাসে ১ লাখ টাকা",
      "Kuwait salary is 40 thousand taka",
      "কাতার থেকে ৫০ হাজার টাকা পাঠিয়েছি",
      "Dhaka to Dubai ticket 45,000 taka",
      "I sent 20,000 taka from Oman for the job exam",
      "Rent in Germany is 500 euros",
      "আমি কুয়েতে ড্রাইভারের কাজ করি, মাসে ৬০ হাজার টাকা পাই",
      "Reminder: your biometrics appointment at the visa application centre is tomorrow at 9:15. Bring your printed confirmation",
      "আপনার ভিসা আবেদনের সিদ্ধান্ত হয়েছে। পাসপোর্ট কুরিয়ারে পাঠানো হবে",
      "চাচা, কাতার থেকে ৩০ হাজার টাকা পাঠিয়েছি, ব্যাংক থেকে তুলে নিও",
      "The Government of Japan will take skilled workers from Bangladesh. Language test dates are on the BMET site",
      "I got the job in Singapore! Salary is 2,400 dollars and the company pays for my flight",
      "Your IELTS result is ready. Log in to your test taker portal to see your scores",
      "Malaysia trip next month: flight 28,000 taka each, hotel split by four. Send me your share when you can",
      "সৌদি আরবে কর্মী নিয়োগ: লাইসেন্স নম্বর আরএল-০০০০, সাক্ষাৎকার শনিবার, টাকা শুধু ব্যাংকে জমা দেবেন",
      "The application fee for the master's programme is 75 euros and is paid by card on the university application site",
      "মেয়ের কানাডার ভর্তির কাগজ এসেছে, এখন ভিসার জন্য আবেদন করব",
      "Please send your passport scan to HR so we can book your flight for the Dubai conference",
      "Embassy closed on 16 December for Victory Day. Appointments will be moved to the next working day",
      "ওমান থেকে আসার সময় তোমার জন্য কী আনব?",
      "Your visa fee payment of 22,755 taka was received at the bank counter. Keep this receipt for the interview",
      "The hajj package from the ministry costs 5 lakh 25 thousand taka this year, register on the official portal",
      "বিদেশ যেতে চাইলে আগে দক্ষতা শিখুন, জেলা কর্মসংস্থান অফিসে খোঁজ নিন",
      "Our student Erasmus grant pays 850 euros a month to each participant in Spain",
      "Work permit holders in Malaysia must renew before 31 January, says the immigration department",
      "ভাই ভিসা রিজেক্ট হয়েছে, কারণ লিখেছে ব্যাংকে টাকা কম ছিল। আবার আবেদন করব",
      "Air ticket Dhaka to Riyadh, 62,000 taka one way, baggage 40 kg",
      "Your visa application has been received. You can track it on the VFS Global website with your reference number",
      "Dear applicant, please bring your passport, one photo and the fee receipt to your interview at the embassy",
      "বোয়েসেলের মাধ্যমে দক্ষিণ কোরিয়ায় কর্মী নিয়োগের লটারির ফল প্রকাশ হয়েছে। ফল দেখুন বোয়েসেলের ওয়েবসাইটে",
      "জাপানে কেয়ারগিভার পদে বিনা খরচে কর্মী পাঠাবে সরকার, আবেদন করতে হবে বিএমইটির ওয়েবসাইটে",
      "Congratulations on your admission to the University of Leeds. Your CAS will be issued after you pay the deposit on our student portal",
      "We are happy to offer you a Commonwealth Scholarship. Your flights and tuition are covered and there is nothing to pay",
      "আপনার পাসপোর্ট তৈরি হয়েছে। স্লিপ নিয়ে আগারগাঁও অফিস থেকে সংগ্রহ করুন",
      "The SEVIS I-901 fee must be paid online before your visa interview",
      "ভাইয়া আমার কানাডার ভিসা হয়েছে! আগামী মাসে ফ্লাইট, দোয়া করবেন",
      "Our agency licence number is RL-0000. The service charge is paid at our bank account and you will get a money receipt",
      "Your Schengen appointment is on 14 January at 10:30. Please arrive 15 minutes early",
      "আম্মু, দুবাই এয়ারপোর্টে নামলাম, ভিজিট ভিসায় কোনো সমস্যা হয়নি",
      "The visa bond is refunded if you leave the country on time",
      "সৌদি আরবে যাওয়ার আগে বিএমইটির তিন দিনের প্রশিক্ষণ নিতে হবে",
      "Thailand hotel booking confirmed, 3 nights, breakfast included, free airport pickup",
      "Your salary for December has been paid. Work permit renewal papers are with HR",
      "Applications for the Erasmus Mundus scholarship close on 15 January. Apply on the programme website",
      "আইইএলটিএস পরীক্ষার রেজিস্ট্রেশন ফি ব্রিটিশ কাউন্সিলের ওয়েবসাইটে কার্ডে দেওয়া যায়",
      "Bring two years of bank statements and your tax certificate for the visa application",
      "The Canadian company will pay for your LMIA and your air ticket, as written in the contract"
    ]
  },
  {
    id: "mig-insider",
    pos: [
      "ভিসা ক্যান্সেল হয়েছে? সমস্যা নাই, এম্বাসিতে আমাদের লোক আছে, পাশ করিয়ে দিবে",
      "Get your US visa interview date moved up to next week, we have a contact inside. 25k only",
      "দূতাবাসে আমার লোক আছে, ভিসা হয়ে যাবে"
    ],
    neg: [
      "ড্রাইভার এম্বাসির সামনে অপেক্ষা করছে, ভিসার কাগজ নিয়ে যাও",
      "Nobody inside the embassy can speed up a visa"
    ]
  },
  {
    id: "mig-visa-link",
    pos: [
      "আপনার কানাডার ভিসা অনুমোদন হয়েছে। এই লিংকে পাসপোর্ট নম্বর দিয়ে দেখুন এবং বাকি টাকা আজই পরিশোধ করুন",
      "Visa approved! See it at this link and pay the balance today"
    ],
    neg: [
      "Your e-visa has been issued. Print a copy and carry it",
      "Your visa is approved. Your passport will be sent by courier"
    ]
  },
  {
    id: "mig-passport-hold",
    pos: [
      "Poland factory job. No experience, no English. We keep your passport until you finish paying the 7 lakh",
      "Your passport stays here. We hold the passport until the balance is paid",
      "টাকা না দিলে পাসপোর্ট ফেরত পাবেন না"
    ],
    neg: [
      "Keep your ticket safe until your flight",
      "The embassy will return your passport by courier"
    ]
  },
  {
    id: "mig-sea-route",
    pos: [
      "লিবিয়া হয়ে ইতালি, বড় জাহাজে, কোনো রিস্ক নাই, পৌঁছানোর পর টাকা",
      "গেম দিয়ে ইতালি পাঠাই, পৌঁছে টাকা",
      "by boat from Libya to Italy, pay on arrival",
      "বোটে করে গ্রিস, পৌঁছানোর পর টাকা দিবেন"
    ],
    neg: [
      "লিবিয়া থেকে ইতালি যাওয়ার পথে নৌকাডুবি, ১২ জন উদ্ধার",
      "We went to Italy by ship on a holiday cruise",
      "সাগরে নৌকায় ঘুরতে ভালো লাগে"
    ]
  }
];
